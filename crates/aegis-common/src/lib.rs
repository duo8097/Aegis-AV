//! Shared foundation types for Aegis AV: errors, configuration and logging.

pub mod config;
pub mod error;
pub mod logging;

pub use config::{Config, LogLevel};
pub use error::{AegisError, ConfigError, Result};
