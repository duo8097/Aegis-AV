//! Logging setup built on [`tracing`].

use std::path::Path;

use crate::config::LogLevel;
use crate::error::AegisError;

/// Keeps the background log-file writer alive.
///
/// The non-blocking file writer stops when this guard is dropped, so the caller
/// must hold it until the process exits.
pub struct LoggingGuard {
    _file: Option<tracing_appender::non_blocking::WorkerGuard>,
}

/// Initialize the global tracing subscriber.
///
/// Records are written to the console and, when `file` is set, to a
/// daily-rotating log file. The returned [`LoggingGuard`] must be kept alive.
///
/// # Errors
/// Returns [`AegisError`] if the subscriber is already set or the log
/// directory cannot be created.
pub fn init(level: LogLevel, file: Option<&Path>) -> Result<LoggingGuard, AegisError> {
    let _ = (level, file);
    todo!("implemented by the logging workstream")
}
