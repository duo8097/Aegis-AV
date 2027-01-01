//! Application configuration loaded from JSON.
//!
//! [`Config`] is intentionally small in M1: it only covers logging, the data
//! directory and the scan limits. Detection, update and IPC settings are added
//! by the milestones that introduce them.

use std::fmt;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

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
    /// Prefix (base name) of a daily-rotating log file. `None` logs to the
    /// console only.
    ///
    /// This is not the exact final file name: the logging layer appends the
    /// UTC date to it, so `aegis.log` becomes e.g. `aegis.log.2026-12-21`.
    pub log_file: Option<PathBuf>,
    /// Directory for persistent Aegis data (logs, database, quarantine).
    ///
    /// Must be an absolute path. Installed deployments set this explicitly
    /// (for example `C:\ProgramData\Aegis`); the [`Default`] value is only a
    /// fallback for development and unconfigured runs.
    pub data_dir: PathBuf,
    /// Hard cap for streamed hashing and signature lookup, in bytes.
    ///
    /// Larger files are reported as skipped, never as clean.
    pub max_file_size: u64,
    /// Cap for the in-memory buffer handed to PE and YARA detectors, in bytes.
    ///
    /// Must not exceed [`Config::max_file_size`]. Larger files are hashed but
    /// only partially analyzed.
    pub max_analysis_size: u64,
    /// Memory budget shared by all scan workers, in bytes.
    ///
    /// Worker concurrency is derived from this and
    /// [`Config::max_analysis_size`] (see [`Config::scan_workers`]).
    pub memory_budget: u64,
    /// Directory containing YARA rules. `None` disables YARA detection.
    ///
    /// A relative path is resolved against [`Config::data_dir`].
    pub yara_rules_dir: Option<PathBuf>,
    /// Signature database file. `None` uses `<data_dir>/signatures/aegis.db`.
    ///
    /// A relative path is resolved against [`Config::data_dir`].
    pub signature_db: Option<PathBuf>,
    /// Whether directory walks follow symbolic links, junctions and other
    /// reparse points.
    pub follow_links: bool,
    /// Extra protected paths that are never quarantined.
    ///
    /// Must be absolute. The built-in protection list cannot be removed.
    pub protected_paths_extra: Vec<PathBuf>,
    /// Glob patterns for files and directories to exclude from scans.
    pub exclusions: Vec<String>,
    /// Roots scanned by a quick scan; `%VAR%` references are expanded.
    pub quick_scan_targets: Vec<PathBuf>,
    /// Roots scanned by a full scan. Empty means every fixed drive.
    ///
    /// Each entry must be absolute.
    pub full_scan_roots: Vec<PathBuf>,
    /// Whether a scan quarantines malicious files automatically (opt-in).
    pub quarantine_on_detect: bool,
    /// How long a clean scan-cache entry is trusted, in days.
    pub cache_ttl_days: u64,
    /// Warn when the quarantine store exceeds this size, in bytes.
    pub quarantine_warn_bytes: u64,
    /// Background-service settings (M3). Ignored by the standalone CLI except
    /// as validated configuration.
    #[serde(default)]
    pub service: ServiceConfig,
}

/// Settings for the M3 background service.
///
/// All fields have safe defaults; unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceConfig {
    /// Enable the file watcher (on-access notification).
    pub watcher_enabled: bool,
    /// Enable polling process monitoring.
    pub process_monitor_enabled: bool,
    /// Process polling interval in milliseconds.
    pub process_poll_interval_ms: u64,
    /// Debounce quiet window for watcher events, in milliseconds.
    pub watcher_debounce_ms: u64,
    /// Maximum queued watcher events before overflow handling.
    pub watcher_queue_max_items: usize,
    /// Maximum total bytes of queued watcher path names.
    pub watcher_queue_max_bytes: usize,
    /// Maximum concurrent connections to the control pipe.
    pub ipc_max_connections: usize,
    /// Maximum IPC frame size in bytes.
    pub ipc_max_frame_bytes: usize,
    /// Maximum IPC request body in bytes.
    pub ipc_max_body_bytes: usize,
    /// Maximum requests per connection within the rate-limit window.
    pub ipc_max_requests_per_connection: u32,
    /// IPC per-connection rate-limit window (ms).
    pub ipc_rate_limit_window_ms: u64,
    /// IPC read timeout per frame (ms).
    pub ipc_read_timeout_ms: u64,
    /// Maximum total lifetime for one IPC connection (ms).
    pub ipc_connection_deadline_ms: u64,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            watcher_enabled: true,
            process_monitor_enabled: true,
            process_poll_interval_ms: 10_000,
            watcher_debounce_ms: 1_500,
            watcher_queue_max_items: 10_000,
            watcher_queue_max_bytes: 16 * 1024 * 1024,
            ipc_max_connections: 4,
            ipc_max_frame_bytes: 1024 * 1024,
            ipc_max_body_bytes: 256 * 1024,
            ipc_max_requests_per_connection: 64,
            ipc_rate_limit_window_ms: 10_000,
            ipc_read_timeout_ms: 5_000,
            ipc_connection_deadline_ms: 30_000,
        }
    }
}

impl ServiceConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.process_poll_interval_ms == 0 {
            return Err(ConfigError::Invalid(
                "service.process_poll_interval_ms must be greater than zero".to_owned(),
            ));
        }
        if self.watcher_debounce_ms == 0 {
            return Err(ConfigError::Invalid(
                "service.watcher_debounce_ms must be greater than zero".to_owned(),
            ));
        }
        if self.watcher_queue_max_items == 0 {
            return Err(ConfigError::Invalid(
                "service.watcher_queue_max_items must be greater than zero".to_owned(),
            ));
        }
        if self.watcher_queue_max_bytes == 0 {
            return Err(ConfigError::Invalid(
                "service.watcher_queue_max_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.ipc_max_connections == 0 {
            return Err(ConfigError::Invalid(
                "service.ipc_max_connections must be greater than zero".to_owned(),
            ));
        }
        if self.ipc_max_frame_bytes == 0 {
            return Err(ConfigError::Invalid(
                "service.ipc_max_frame_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.ipc_max_body_bytes == 0 || self.ipc_max_body_bytes > self.ipc_max_frame_bytes {
            return Err(ConfigError::Invalid(
                "service.ipc_max_body_bytes must be > 0 and <= service.ipc_max_frame_bytes"
                    .to_owned(),
            ));
        }
        if self.ipc_max_requests_per_connection == 0 {
            return Err(ConfigError::Invalid(
                "service.ipc_max_requests_per_connection must be greater than zero".to_owned(),
            ));
        }
        if self.ipc_rate_limit_window_ms == 0 {
            return Err(ConfigError::Invalid(
                "service.ipc_rate_limit_window_ms must be greater than zero".to_owned(),
            ));
        }
        if self.ipc_read_timeout_ms == 0 {
            return Err(ConfigError::Invalid(
                "service.ipc_read_timeout_ms must be greater than zero".to_owned(),
            ));
        }
        if self.ipc_connection_deadline_ms == 0 {
            return Err(ConfigError::Invalid(
                "service.ipc_connection_deadline_ms must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: LogLevel::Info,
            log_file: None,
            data_dir: default_data_dir(),
            max_file_size: 128 * 1024 * 1024,
            max_analysis_size: 16 * 1024 * 1024,
            memory_budget: 256 * 1024 * 1024,
            yara_rules_dir: None,
            signature_db: None,
            follow_links: false,
            protected_paths_extra: Vec::new(),
            exclusions: Vec::new(),
            quick_scan_targets: default_quick_scan_targets(),
            full_scan_roots: Vec::new(),
            quarantine_on_detect: false,
            cache_ttl_days: 7,
            quarantine_warn_bytes: 1024 * 1024 * 1024,
            service: ServiceConfig::default(),
        }
    }
}

/// Default quick-scan roots, relative to environment variables.
///
/// They are expanded at scan time; entries whose variable is unset or whose
/// directory does not exist are skipped.
fn default_quick_scan_targets() -> Vec<PathBuf> {
    [
        r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp",
        r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\StartUp",
        r"%WINDIR%\System32\Tasks",
        r"%TEMP%",
        r"%WINDIR%\Temp",
        r"%LOCALAPPDATA%\Temp",
        r"%USERPROFILE%\Downloads",
        r"%USERPROFILE%\Desktop",
        r"%PROGRAMDATA%",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

/// Resolve the fallback data directory used by [`Config::default`].
///
/// The result is absolute and never depends on the current working directory:
///
/// 1. On Windows, the `ProgramData` known folder from
///    [`crate::win32::program_data_directory`] (`SHGetKnownFolderPath`), never
///    from an environment variable, giving `<ProgramData>\Aegis`;
/// 2. otherwise `%PROGRAMDATA%\Aegis` when `PROGRAMDATA` is set,
/// 3. `$XDG_DATA_HOME/aegis`,
/// 4. `$HOME/.local/share/aegis`,
/// 5. [`std::env::temp_dir`]`/aegis` as the last resort.
///
/// Empty and relative environment variables are treated as unset, so a
/// bogus `HOME=relative` cannot make the result relative. The temporary
/// directory in the last resort is made absolute with
/// [`std::path::absolute`]; if that fails (only when the working directory is
/// inaccessible) the current directory is used instead.
fn default_data_dir() -> PathBuf {
    let env_path = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };

    #[cfg(windows)]
    if let Ok(program_data) = crate::win32::program_data_directory() {
        return program_data.join("Aegis");
    }

    if let Some(program_data) = env_path("PROGRAMDATA") {
        program_data.join("Aegis")
    } else if let Some(xdg_data_home) = env_path("XDG_DATA_HOME") {
        xdg_data_home.join("aegis")
    } else if let Some(home) = env_path("HOME") {
        home.join(".local").join("share").join("aegis")
    } else {
        let temp = std::env::temp_dir();
        std::path::absolute(&temp)
            .or_else(|_| std::env::current_dir())
            .unwrap_or(temp)
            .join("aegis")
    }
}

/// Largest configuration file accepted by [`Config::load`], in bytes.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

impl Config {
    /// File name looked up in the current directory when no explicit path is given.
    pub const DEFAULT_FILE_NAME: &'static str = "aegis.json";

    /// Load and validate a configuration file.
    ///
    /// Configuration files must be UTF-8; a leading UTF-8 byte-order mark is
    /// accepted and stripped. The contents are parsed as JSON. Missing fields
    /// fall back to their [`Default`] values (see the `serde(default)`
    /// attribute on [`Config`]), and unknown fields are rejected.
    ///
    /// Only regular files are read, and at most [`MAX_CONFIG_BYTES`] of them,
    /// so reading cannot exhaust memory. (Opening a special file such as a
    /// FIFO can still block; pass regular configuration files.)
    ///
    /// # Errors
    /// Returns [`ConfigError`] if the file cannot be read (including when it
    /// is not a regular file or is not valid UTF-8), is larger than
    /// [`MAX_CONFIG_BYTES`], is not valid JSON, or fails [`Config::validate`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let read_error = |source: std::io::Error| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        };

        let file = std::fs::File::open(path).map_err(read_error)?;
        if !file.metadata().map_err(read_error)?.file_type().is_file() {
            return Err(ConfigError::Read {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "configuration path is not a regular file",
                ),
            });
        }

        let mut contents = String::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut contents)
            .map_err(read_error)?;
        if contents.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid(format!(
                "configuration file `{}` exceeds the {MAX_CONFIG_BYTES} byte limit",
                path.display()
            )));
        }

        let contents = contents.strip_prefix('\u{feff}').unwrap_or(&contents);
        let config: Self = serde_json::from_str(contents).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration.
    ///
    /// The rules are purely syntactic (nothing is touched on disk) and are
    /// intended to be extended as new fields are added:
    ///
    /// - `data_dir` must not be empty and must be absolute, so that data is
    ///   never written relative to the current working directory.
    /// - `max_file_size`, `max_analysis_size` and `memory_budget` must be
    ///   positive; `max_analysis_size` must not exceed `max_file_size`, and
    ///   `memory_budget` must be at least twice `max_analysis_size` (one
    ///   analysis buffer plus parser/YARA overhead per worker).
    /// - when `log_file`, `signature_db` or `yara_rules_dir` is set, it must
    ///   not be empty; the first two must name a file, i.e. not end in a
    ///   directory separator.
    /// - a relative path in those fields must stay inside `data_dir`, so it
    ///   must not contain a `Prefix`, `RootDir` or `ParentDir` component (on
    ///   Windows this rejects `\logs\a.log` and `C:logs\a.log`). Absolute paths
    ///   are allowed and used unchanged.
    ///
    /// # Errors
    /// Returns [`ConfigError::Invalid`] when a path is empty, `data_dir` is
    /// relative, a size limit is inconsistent, a log/database path does not
    /// point at a file name, or a relative path escapes `data_dir`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::Invalid(
                "data_dir must not be empty".to_owned(),
            ));
        }

        if !self.data_dir.is_absolute() {
            return Err(ConfigError::Invalid(format!(
                "data_dir must be an absolute path, got `{}`",
                self.data_dir.display()
            )));
        }

        if self.max_file_size == 0 {
            return Err(ConfigError::Invalid(
                "max_file_size must be greater than zero".to_owned(),
            ));
        }

        if self.max_analysis_size == 0 {
            return Err(ConfigError::Invalid(
                "max_analysis_size must be greater than zero".to_owned(),
            ));
        }

        if self.max_analysis_size > self.max_file_size {
            return Err(ConfigError::Invalid(format!(
                "max_analysis_size ({}) must not exceed max_file_size ({})",
                self.max_analysis_size, self.max_file_size
            )));
        }

        if self.memory_budget < self.max_analysis_size.saturating_mul(2) {
            return Err(ConfigError::Invalid(format!(
                "memory_budget ({}) must be at least twice max_analysis_size ({})",
                self.memory_budget, self.max_analysis_size
            )));
        }

        if let Some(log_file) = &self.log_file {
            validate_contained_path("log_file", log_file, true)?;
        }

        if let Some(signature_db) = &self.signature_db {
            validate_contained_path("signature_db", signature_db, true)?;
        }

        if let Some(rules_dir) = &self.yara_rules_dir {
            validate_contained_path("yara_rules_dir", rules_dir, false)?;
        }

        for (index, path) in self.protected_paths_extra.iter().enumerate() {
            if path.as_os_str().is_empty() || !path.is_absolute() {
                return Err(ConfigError::Invalid(format!(
                    "protected_paths_extra[{index}] must be an absolute path, got `{}`",
                    path.display()
                )));
            }
        }

        for (index, root) in self.full_scan_roots.iter().enumerate() {
            if root.as_os_str().is_empty() || !root.is_absolute() {
                return Err(ConfigError::Invalid(format!(
                    "full_scan_roots[{index}] must be an absolute path, got `{}`",
                    root.display()
                )));
            }
        }

        for target in &self.quick_scan_targets {
            if target.as_os_str().is_empty() {
                return Err(ConfigError::Invalid(
                    "quick_scan_targets entries must not be empty".to_owned(),
                ));
            }
        }

        for pattern in &self.exclusions {
            crate::exclusions::validate_pattern(pattern)
                .map_err(|error| ConfigError::Invalid(format!("exclusions: {error}")))?;
        }

        if self.cache_ttl_days == 0 {
            return Err(ConfigError::Invalid(
                "cache_ttl_days must be greater than zero".to_owned(),
            ));
        }

        if self.quarantine_warn_bytes == 0 {
            return Err(ConfigError::Invalid(
                "quarantine_warn_bytes must be greater than zero".to_owned(),
            ));
        }

        self.service.validate()?;

        Ok(())
    }

    /// Directory containing quarantined objects and their metadata.
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.data_dir.join("quarantine")
    }

    /// Directory containing encrypted quarantine objects.
    #[must_use]
    pub fn quarantine_objects_dir(&self) -> PathBuf {
        self.quarantine_dir().join("objects")
    }

    /// Directory containing DPAPI-protected keys.
    #[must_use]
    pub fn key_dir(&self) -> PathBuf {
        self.data_dir.join("keys")
    }

    /// Directory containing the append-only audit logs.
    #[must_use]
    pub fn audit_dir(&self) -> PathBuf {
        self.data_dir.join("audit")
    }

    /// Path of the operational SQLite database (scan cache, sessions,
    /// quarantine index).
    #[must_use]
    pub fn state_db_path(&self) -> PathBuf {
        self.data_dir.join("state").join("aegis-state.db")
    }

    /// Resolve the configured log file prefix to a concrete path.
    ///
    /// Returns `None` when [`Config::log_file`] is unset. An absolute
    /// `log_file` is returned unchanged; a relative one is resolved against
    /// [`Config::data_dir`], never against the current working directory.
    ///
    /// The returned path is still a prefix, not the exact final file: the
    /// logging layer appends the UTC date to it (e.g.
    /// `aegis.log.2026-12-21`).
    ///
    /// Callers should validate the configuration first: [`Config::validate`]
    /// rejects relative log files that would escape [`Config::data_dir`].
    #[must_use]
    pub fn log_file_path(&self) -> Option<PathBuf> {
        let log_file = self.log_file.as_ref()?;
        Some(if log_file.is_absolute() {
            log_file.clone()
        } else {
            self.data_dir.join(log_file)
        })
    }

    /// Resolve the signature database path.
    ///
    /// Uses [`Config::signature_db`] when set (relative paths against
    /// [`Config::data_dir`]), otherwise `<data_dir>/signatures/aegis.db`.
    #[must_use]
    pub fn signature_db_path(&self) -> PathBuf {
        match &self.signature_db {
            Some(path) if path.is_absolute() => path.clone(),
            Some(path) => self.data_dir.join(path),
            None => self.data_dir.join("signatures").join("aegis.db"),
        }
    }

    /// Resolve the YARA rules directory, if configured.
    ///
    /// A relative [`Config::yara_rules_dir`] is resolved against
    /// [`Config::data_dir`].
    #[must_use]
    pub fn yara_rules_path(&self) -> Option<PathBuf> {
        self.yara_rules_dir.as_ref().map(|path| {
            if path.is_absolute() {
                path.clone()
            } else {
                self.data_dir.join(path)
            }
        })
    }

    /// Number of concurrent scan workers allowed by the memory budget.
    ///
    /// Each worker may hold one analysis buffer plus parser/YARA overhead, so
    /// two times [`Config::max_analysis_size`] is charged per worker. The
    /// result is at least 1 and at most the available parallelism.
    #[must_use]
    pub fn scan_workers(&self) -> usize {
        let per_worker = self.max_analysis_size.saturating_mul(2).max(1);
        let by_budget = usize::try_from(self.memory_budget / per_worker)
            .unwrap_or(usize::MAX)
            .max(1);
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        by_budget.min(cpus)
    }
}

/// Validate an optional path field that is resolved against `data_dir`.
///
/// Rejects empty values, paths without a file name when `must_name_file` is
/// set, and relative paths that could escape `data_dir` (`Prefix`, `RootDir`
/// or `ParentDir` components).
fn validate_contained_path(
    field: &str,
    path: &Path,
    must_name_file: bool,
) -> Result<(), ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{field} must not be empty when set"
        )));
    }

    if must_name_file && (path.file_name().is_none() || ends_with_separator(path)) {
        return Err(ConfigError::Invalid(format!(
            "{field} must include a file name, got `{}`",
            path.display()
        )));
    }

    if path.is_relative()
        && path.components().any(|component| {
            matches!(
                component,
                Component::Prefix(_) | Component::RootDir | Component::ParentDir
            )
        })
    {
        return Err(ConfigError::Invalid(format!(
            "relative {field} must stay inside data_dir, got `{}`",
            path.display()
        )));
    }

    Ok(())
}

/// Whether `path` ends in a directory separator.
///
/// [`Path::file_name`] already normalizes trailing separators away, so it
/// cannot distinguish `logs/app.log` from `logs/app.log/`. Both `/` and `\`
/// are checked because on Windows either one separates components.
fn ends_with_separator(path: &Path) -> bool {
    path.as_os_str().to_string_lossy().ends_with(['/', '\\'])
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use tempfile::tempdir;

    use super::*;

    fn write_config(dir: &Path, name: &str, contents: &str) -> PathBuf {
        write_config_bytes(dir, name, contents.as_bytes())
    }

    fn write_config_bytes(dir: &Path, name: &str, contents: &[u8]) -> PathBuf {
        let path = dir.join(name);
        let mut file =
            std::fs::File::create(&path).expect("configuration test file should be created");
        file.write_all(contents)
            .expect("configuration test contents should be written");
        path
    }

    /// An absolute data directory that is never created or written to.
    fn absolute_data_dir() -> PathBuf {
        std::env::temp_dir().join("aegis-config-tests")
    }

    /// A valid configuration with an absolute data directory.
    fn valid_config() -> Config {
        Config {
            log_level: LogLevel::Info,
            log_file: None,
            data_dir: absolute_data_dir(),
            ..Config::default()
        }
    }

    #[test]
    fn default_values_are_as_documented() {
        let config = Config::default();
        assert_eq!(config.log_level, LogLevel::Info);
        assert_eq!(config.log_file, None);
        assert!(
            config.data_dir.is_absolute(),
            "default data_dir should be absolute, got `{}`",
            config.data_dir.display()
        );
        assert_eq!(Config::DEFAULT_FILE_NAME, "aegis.json");
    }

    #[test]
    fn full_json_round_trips() {
        let config = Config {
            log_level: LogLevel::Warn,
            log_file: Some(PathBuf::from("logs").join("aegis.log")),
            data_dir: absolute_data_dir(),
            ..Config::default()
        };
        let json = serde_json::to_string(&config).expect("configuration should serialize");
        let parsed: Config = serde_json::from_str(&json).expect("configuration should deserialize");
        assert_eq!(parsed, config);
    }

    #[test]
    fn full_json_object_is_parsed() {
        let json = r#"{
            "log_level": "debug",
            "log_file": "logs/aegis.log",
            "data_dir": "custom-data"
        }"#;
        let config: Config = serde_json::from_str(json).expect("configuration should deserialize");
        assert_eq!(config.log_level, LogLevel::Debug);
        assert_eq!(config.log_file, Some(PathBuf::from("logs/aegis.log")));
        assert_eq!(config.data_dir, PathBuf::from("custom-data"));
    }

    #[test]
    fn partial_json_falls_back_to_defaults() {
        let json = r#"{ "log_level": "error" }"#;
        let config: Config = serde_json::from_str(json).expect("configuration should deserialize");
        assert_eq!(config.log_level, LogLevel::Error);
        assert_eq!(config.log_file, None);
        assert!(
            config.data_dir.is_absolute(),
            "defaulted data_dir should be absolute, got `{}`",
            config.data_dir.display()
        );
    }

    #[test]
    fn empty_json_object_uses_defaults() {
        let config: Config = serde_json::from_str("{}").expect("configuration should deserialize");
        assert_eq!(config.log_level, LogLevel::Info);
        assert_eq!(config.log_file, None);
        assert!(
            config.data_dir.is_absolute(),
            "defaulted data_dir should be absolute, got `{}`",
            config.data_dir.display()
        );
    }

    #[test]
    fn unknown_field_is_rejected() {
        let json = r#"{ "log_level": "info", "surprise": true }"#;
        let error =
            serde_json::from_str::<Config>(json).expect_err("unknown fields must be rejected");
        assert!(
            error.to_string().contains("unknown field"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn load_reads_a_valid_file() {
        let dir = tempdir().expect("temporary directory should be created");
        let data_dir = dir.path().join("data");
        let contents = serde_json::json!({
            "log_level": "trace",
            "data_dir": data_dir.clone()
        })
        .to_string();
        let path = write_config(dir.path(), "aegis.json", &contents);
        let config = Config::load(&path).expect("configuration should load");
        assert_eq!(config.log_level, LogLevel::Trace);
        assert_eq!(config.data_dir, data_dir);
    }

    #[test]
    fn load_missing_file_is_a_read_error() {
        let dir = tempdir().expect("temporary directory should be created");
        let path = dir.path().join("does-not-exist.json");
        match Config::load(&path) {
            Err(ConfigError::Read {
                path: error_path, ..
            }) => assert_eq!(error_path, path),
            other => panic!("expected ConfigError::Read, got {other:?}"),
        }
    }

    #[test]
    fn load_malformed_json_is_a_parse_error() {
        let dir = tempdir().expect("temporary directory should be created");
        let path = write_config(dir.path(), "aegis.json", "{ not json");
        match Config::load(&path) {
            Err(ConfigError::Parse {
                path: error_path, ..
            }) => assert_eq!(error_path, path),
            other => panic!("expected ConfigError::Parse, got {other:?}"),
        }
    }

    #[test]
    fn load_propagates_validation_errors() {
        let dir = tempdir().expect("temporary directory should be created");
        let path = write_config(
            dir.path(),
            "aegis.json",
            r#"{ "data_dir": "relative-data" }"#,
        );
        match Config::load(&path) {
            Err(ConfigError::Invalid(message)) => {
                assert!(
                    message.contains("absolute"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected ConfigError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn load_strips_a_utf8_bom() {
        let dir = tempdir().expect("temporary directory should be created");
        let data_dir = dir.path().join("data");
        let json = serde_json::json!({ "data_dir": data_dir }).to_string();
        let mut contents = b"\xef\xbb\xbf".to_vec();
        contents.extend_from_slice(json.as_bytes());
        let path = write_config_bytes(dir.path(), "aegis.json", &contents);
        let config = Config::load(&path).expect("a BOM-prefixed configuration should load");
        assert_eq!(config.data_dir, data_dir);
    }

    #[test]
    fn load_invalid_utf8_is_a_read_error() {
        let dir = tempdir().expect("temporary directory should be created");
        let path = write_config_bytes(dir.path(), "aegis.json", &[0xff, 0xfe, 0xfd]);
        match Config::load(&path) {
            Err(ConfigError::Read {
                path: error_path, ..
            }) => assert_eq!(error_path, path),
            other => panic!("expected ConfigError::Read, got {other:?}"),
        }
    }

    #[test]
    fn load_oversized_file_is_invalid() {
        let dir = tempdir().expect("temporary directory should be created");
        let oversized =
            vec![b' '; usize::try_from(MAX_CONFIG_BYTES).expect("limit fits usize") + 1];
        let path = write_config_bytes(dir.path(), "aegis.json", &oversized);
        match Config::load(&path) {
            Err(ConfigError::Invalid(message)) => assert!(
                message.contains("byte limit"),
                "unexpected message: {message}"
            ),
            other => panic!("expected ConfigError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn load_directory_is_a_read_error() {
        let dir = tempdir().expect("temporary directory should be created");
        match Config::load(dir.path()) {
            Err(ConfigError::Read {
                path: error_path, ..
            }) => assert_eq!(error_path, dir.path()),
            other => panic!("expected ConfigError::Read, got {other:?}"),
        }
    }

    #[test]
    fn load_non_regular_file_is_a_read_error() {
        #[cfg(windows)]
        let path = PathBuf::from("NUL");
        #[cfg(not(windows))]
        let path = PathBuf::from("/dev/null");

        match Config::load(&path) {
            Err(ConfigError::Read { .. }) => {}
            other => panic!("expected ConfigError::Read for a device, got {other:?}"),
        }
    }

    #[test]
    fn empty_data_dir_is_invalid() {
        let config = Config {
            data_dir: PathBuf::new(),
            ..valid_config()
        };
        match config.validate() {
            Err(ConfigError::Invalid(message)) => {
                assert!(
                    message.contains("data_dir") && message.contains("empty"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected ConfigError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn empty_log_file_is_invalid() {
        let config = Config {
            log_file: Some(PathBuf::new()),
            ..valid_config()
        };
        match config.validate() {
            Err(ConfigError::Invalid(message)) => {
                assert!(
                    message.contains("log_file") && message.contains("empty"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected ConfigError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn log_file_ending_in_separator_is_invalid() {
        for path in ["logs/", "logs\\"] {
            let config = Config {
                log_file: Some(PathBuf::from(path)),
                ..valid_config()
            };
            match config.validate() {
                Err(ConfigError::Invalid(message)) => assert!(
                    message.contains("file name"),
                    "unexpected message for {path:?}: {message}"
                ),
                other => panic!("expected ConfigError::Invalid for {path:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn log_file_without_file_name_is_invalid() {
        let config = Config {
            log_file: Some(PathBuf::from("/")),
            ..valid_config()
        };
        match config.validate() {
            Err(ConfigError::Invalid(_)) => {}
            other => panic!("expected ConfigError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn parent_dir_log_file_is_invalid() {
        let log_file = PathBuf::from("..").join("..").join("x.log");
        let config = Config {
            log_file: Some(log_file.clone()),
            ..valid_config()
        };
        match config.validate() {
            Err(ConfigError::Invalid(message)) => assert!(
                message.contains("data_dir"),
                "unexpected message for {log_file:?}: {message}"
            ),
            other => panic!("expected ConfigError::Invalid for {log_file:?}, got {other:?}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_rooted_log_file_is_invalid() {
        for path in [r"\logs\a.log", r"C:logs\a.log"] {
            let config = Config {
                log_file: Some(PathBuf::from(path)),
                ..valid_config()
            };
            match config.validate() {
                Err(ConfigError::Invalid(message)) => assert!(
                    message.contains("data_dir"),
                    "unexpected message for {path:?}: {message}"
                ),
                other => panic!("expected ConfigError::Invalid for {path:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn valid_log_file_passes() {
        let config = Config {
            log_file: Some(PathBuf::from("logs").join("aegis.log")),
            ..valid_config()
        };
        config
            .validate()
            .expect("a log file with a file name should be valid");
    }

    #[test]
    fn absolute_data_dir_passes() {
        valid_config()
            .validate()
            .expect("an absolute data directory should be valid");
    }

    #[test]
    fn relative_data_dir_is_rejected() {
        let config = Config {
            data_dir: PathBuf::from("relative-data"),
            ..valid_config()
        };
        match config.validate() {
            Err(ConfigError::Invalid(message)) => {
                assert!(
                    message.contains("absolute"),
                    "unexpected message: {message}"
                );
            }
            other => panic!("expected ConfigError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn log_file_path_is_none_when_log_file_is_unset() {
        assert_eq!(valid_config().log_file_path(), None);
    }

    #[test]
    fn relative_log_file_is_resolved_under_data_dir() {
        let data_dir = absolute_data_dir();
        let config = Config {
            log_file: Some(PathBuf::from("logs").join("aegis.log")),
            ..valid_config()
        };
        assert_eq!(
            config.log_file_path(),
            Some(data_dir.join("logs").join("aegis.log"))
        );
    }

    #[test]
    fn absolute_log_file_is_unchanged() {
        let log_file = absolute_data_dir().join("logs").join("aegis.log");
        let config = Config {
            log_file: Some(log_file.clone()),
            ..valid_config()
        };
        assert_eq!(config.log_file_path(), Some(log_file));
    }

    #[test]
    fn default_scan_limits_are_documented_values() {
        let config = Config::default();
        assert_eq!(config.max_file_size, 128 * 1024 * 1024);
        assert_eq!(config.max_analysis_size, 16 * 1024 * 1024);
        assert_eq!(config.memory_budget, 256 * 1024 * 1024);
        assert_eq!(config.yara_rules_dir, None);
        assert_eq!(config.signature_db, None);
        assert!(!config.follow_links);
        config.validate().expect("defaults must be valid");
    }

    #[test]
    fn inconsistent_size_limits_are_rejected() {
        let cases = [
            Config {
                max_file_size: 0,
                ..valid_config()
            },
            Config {
                max_analysis_size: 0,
                ..valid_config()
            },
            Config {
                max_file_size: 10,
                max_analysis_size: 11,
                ..valid_config()
            },
            Config {
                max_analysis_size: 50,
                memory_budget: 99,
                ..valid_config()
            },
        ];
        for config in cases {
            assert!(
                matches!(config.validate(), Err(ConfigError::Invalid(_))),
                "expected an invalid configuration for {config:?}"
            );
        }
    }

    #[test]
    fn signature_db_path_defaults_under_data_dir() {
        let config = valid_config();
        assert_eq!(
            config.signature_db_path(),
            config.data_dir.join("signatures").join("aegis.db")
        );

        let config = Config {
            signature_db: Some(PathBuf::from("custom.db")),
            ..valid_config()
        };
        assert_eq!(
            config.signature_db_path(),
            config.data_dir.join("custom.db")
        );

        let absolute = absolute_data_dir().join("abs.db");
        let config = Config {
            signature_db: Some(absolute.clone()),
            ..valid_config()
        };
        assert_eq!(config.signature_db_path(), absolute);
    }

    #[test]
    fn yara_rules_path_resolves_against_data_dir() {
        assert_eq!(valid_config().yara_rules_path(), None);

        let config = Config {
            yara_rules_dir: Some(PathBuf::from("rules")),
            ..valid_config()
        };
        assert_eq!(
            config.yara_rules_path(),
            Some(config.data_dir.join("rules"))
        );
    }

    #[test]
    fn scan_workers_is_bounded_by_budget_and_cpus() {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let workers = valid_config().scan_workers();
        assert!((1..=cpus).contains(&workers));

        let tiny = Config {
            max_file_size: 1,
            max_analysis_size: 1,
            memory_budget: 1,
            ..valid_config()
        };
        assert_eq!(tiny.scan_workers(), 1);
    }
}
