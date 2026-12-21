//! Application configuration loaded from JSON.
//!
//! [`Config`] is intentionally small in M0: it only covers logging and the
//! data directory. Detection, scanning and update settings are added by the
//! milestones that introduce them.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Severity filter applied to log records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Fine-grained diagnostic events.
    Trace,
    /// Developer-oriented diagnostics.
    Debug,
    /// Default: normal operational events.
    #[default]
    Info,
    /// Recoverable problems.
    Warn,
    /// Failures.
    Error,
}

impl LogLevel {
    /// Convert to the matching [`tracing::Level`].
    #[must_use]
    pub fn as_tracing(self) -> tracing::Level {
        match self {
            Self::Trace => tracing::Level::TRACE,
            Self::Debug => tracing::Level::DEBUG,
            Self::Info => tracing::Level::INFO,
            Self::Warn => tracing::Level::WARN,
            Self::Error => tracing::Level::ERROR,
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        };
        f.write_str(name)
    }
}

/// Root configuration for Aegis AV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Minimum severity written to the log sinks.
    pub log_level: LogLevel,
    /// Path of a daily-rotating log file. `None` logs to the console only.
    pub log_file: Option<PathBuf>,
    /// Directory for persistent Aegis data (logs, database, quarantine).
    pub data_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: LogLevel::Info,
            log_file: None,
            data_dir: PathBuf::from("aegis-data"),
        }
    }
}

impl Config {
    /// File name looked up in the current directory when no explicit path is given.
    pub const DEFAULT_FILE_NAME: &'static str = "aegis.json";

    /// Load and validate a configuration file.
    ///
    /// # Errors
    /// Returns [`ConfigError`] if the file cannot be read, is not valid JSON,
    /// or fails [`Config::validate`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Err(ConfigError::Invalid(format!(
            "configuration loading is not implemented yet (requested {})",
            path.as_ref().display()
        )))
    }

    /// Validate the configuration.
    ///
    /// # Errors
    /// Returns [`ConfigError::Invalid`] when a path is empty or a log file
    /// path does not point at a file name.
    pub fn validate(&self) -> Result<(), ConfigError> {
        Err(ConfigError::Invalid(
            "configuration validation is not implemented yet".to_owned(),
        ))
    }
}
