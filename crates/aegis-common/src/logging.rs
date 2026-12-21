//! Logging setup built on [`tracing`].
//!
//! [`init`] installs the process-wide subscriber once. Records always go to
//! STDERR (stdout stays reserved for CLI output) and, optionally, to a
//! daily-rotating log file.

use std::io::IsTerminal;
use std::path::Path;

use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::LogLevel;
use crate::error::AegisError;

/// Keeps the background log-file writer alive.
///
/// The non-blocking file writer stops when this guard is dropped, so the caller
/// must hold it until the process exits.
#[must_use]
pub struct LoggingGuard {
    _file: Option<tracing_appender::non_blocking::WorkerGuard>,
}

/// Initialize the global tracing subscriber.
///
/// Records are written to the console (STDERR) and, when `file` is set, to a
/// daily-rotating log file. The returned [`LoggingGuard`] must be kept alive
/// for as long as logging should continue; dropping it stops the background
/// file writer.
///
/// The global filter is set from `level`; `RUST_LOG` is deliberately ignored so
/// that the application configuration is the single source of truth.
///
/// When `file` is `Some`, its parent directory is created if missing and the
/// file name is used as the base name of the rotating log files. The log
/// directory and file are created before the global subscriber is installed, so
/// they may remain on disk if installation fails.
///
/// # Errors
/// Returns [`AegisError::Logging`] if the global subscriber is already
/// installed, if `file` does not name a file, if that file name is not valid
/// UTF-8, or if the rolling file appender cannot be initialized (for example
/// because the log file cannot be opened). Returns [`AegisError::Io`] if the log
/// directory cannot be created.
pub fn init(level: LogLevel, file: Option<&Path>) -> Result<LoggingGuard, AegisError> {
    let filter = LevelFilter::from_level(level.as_tracing());

    let console = fmt::layer().with_writer(std::io::stderr).with_ansi(
        std::io::stderr().is_terminal()
            && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty()),
    );

    let (file_layer, guard) = match file {
        Some(path) => {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let file_name = path
                .file_name()
                .and_then(|file_name| file_name.to_str())
                .ok_or_else(|| {
                    AegisError::Logging(format!(
                        "log file path {} does not name a UTF-8 file",
                        path.display()
                    ))
                })?;

            std::fs::create_dir_all(parent)?;

            let appender = RollingFileAppender::builder()
                .rotation(Rotation::DAILY)
                .filename_prefix(file_name)
                .build(parent)
                .map_err(|err| AegisError::Logging(err.to_string()))?;
            let (writer, guard) = tracing_appender::non_blocking(appender);
            let layer = fmt::layer().with_ansi(false).with_writer(writer);
            (Some(layer), Some(guard))
        }
        None => (None, None),
    };

    tracing_subscriber::registry()
        .with(filter)
        .with(console)
        .with(file_layer)
        .try_init()
        .map_err(|err| AegisError::Logging(err.to_string()))?;

    Ok(LoggingGuard { _file: guard })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_installs_once_and_writes_log_file() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let log_path = dir.path().join("logs").join("aegis.log");

        let guard = init(LogLevel::Info, Some(&log_path)).expect("first init succeeds");
        let log_dir = log_path.parent().expect("log path has a parent");
        assert!(log_dir.is_dir(), "init should create the log directory");

        tracing::info!("record written to the rolling log file");

        let second = init(LogLevel::Info, Some(&log_path));
        let err = second.err().expect("a second init must fail");
        assert!(
            matches!(err, AegisError::Logging(_)),
            "a second init must fail with AegisError::Logging, got {err:?}"
        );

        // Dropping the guard flushes the non-blocking writer to disk.
        drop(guard);

        let entries: Vec<_> = std::fs::read_dir(log_dir)
            .expect("read log directory")
            .map(|entry| entry.expect("read dir entry").path())
            .collect();
        // The daily appender names files `<prefix>.<YYYY-MM-DD>`; do not assume
        // a single file, a run crossing UTC midnight may have created two.
        let found = entries.iter().any(|entry| {
            std::fs::read_to_string(entry)
                .expect("read rotated log file")
                .contains("record written to the rolling log file")
        });
        assert!(
            found,
            "a rotated log file should contain the emitted record, got {entries:?}"
        );
    }
}
