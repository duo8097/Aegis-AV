//! Command-line interface for Aegis AV.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aegis_common::logging::{self, LoggingGuard};
use aegis_common::{Config, ConfigError};
use clap::{Parser, Subcommand};

/// Process exit codes used by the CLI.
///
/// The numeric values are part of the CLI contract, so scripts can tell a
/// usage error apart from a runtime failure, an unimplemented command or a
/// detected threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)] // `Usage` and `ThreatDetected` are reserved, documented codes.
enum CliExitCode {
    /// The command completed successfully.
    Success = 0,
    /// A runtime error, such as an invalid or unreadable configuration.
    Error = 1,
    /// Reserved for clap usage errors (invalid arguments). Never produced directly.
    Usage = 2,
    /// The command is recognized but not implemented yet.
    NotImplemented = 3,
    /// Reserved for a future scanner that detected a threat.
    ThreatDetected = 4,
}

impl CliExitCode {
    /// Numeric value handed to the operating system.
    const fn code(self) -> u8 {
        self as u8
    }
}

impl From<CliExitCode> for ExitCode {
    fn from(code: CliExitCode) -> Self {
        Self::from(code.code())
    }
}

/// Aegis AV command-line interface.
#[derive(Debug, Parser)]
#[command(name = "aegis", version, about = "Command-line interface for Aegis AV")]
struct Cli {
    /// Path to the configuration file.
    ///
    /// When omitted, `aegis.json` in the current directory is used if it can
    /// be read; otherwise the built-in defaults apply.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
enum Command {
    /// Print version information.
    Version,

    /// Inspect the configuration.
    Config {
        /// Configuration action to perform.
        #[command(subcommand)]
        command: ConfigCommand,
    },

    /// Scan a path for threats.
    Scan {
        /// Path to scan.
        path: PathBuf,
    },
}

/// Actions available under `aegis config`.
#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Load, validate and print the configuration.
    Check,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // `version` is a diagnostic command: it must work even when the
    // configuration is missing or broken, so it is handled before any
    // configuration or logging setup.
    if matches!(cli.command, Command::Version) {
        print_version();
        return CliExitCode::Success.into();
    }

    let config = match load_config(cli.config.as_deref()) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("{message}");
            return CliExitCode::Error.into();
        }
    };

    // The guard keeps the non-blocking log writer alive until `main` returns.
    let _logging = match init_logging(&config) {
        Ok(guard) => guard,
        Err(message) => {
            eprintln!("{message}");
            return CliExitCode::Error.into();
        }
    };

    run(cli.command, &config).into()
}

/// Print the CLI version.
fn print_version() {
    println!("aegis {}", env!("CARGO_PKG_VERSION"));
}

/// Initialize logging from `config`: console output plus an optional rotating file.
fn init_logging(config: &Config) -> Result<LoggingGuard, String> {
    let log_file = config.log_file_path();
    logging::init(config.log_level, log_file.as_deref())
        .map_err(|error| format!("failed to initialize logging: {error}"))
}

/// Dispatch a parsed command to its handler.
///
/// `version` is handled here too so the dispatch stays exhaustive; `main`
/// short-circuits it before configuration setup.
fn run(command: Command, config: &Config) -> CliExitCode {
    match command {
        Command::Version => {
            print_version();
            CliExitCode::Success
        }
        Command::Config {
            command: ConfigCommand::Check,
        } => config_check(config),
        Command::Scan { path } => scan(&path),
    }
}

/// Print the validated configuration as pretty JSON.
fn config_check(config: &Config) -> CliExitCode {
    match serde_json::to_string_pretty(config) {
        Ok(json) => {
            println!("{json}");
            CliExitCode::Success
        }
        Err(error) => {
            eprintln!("failed to render configuration: {error}");
            CliExitCode::Error
        }
    }
}

/// Placeholder scan: M0 has no detection engine.
fn scan(path: &Path) -> CliExitCode {
    tracing::info!(path = %path.display(), "scan requested");
    eprintln!("scan is not implemented yet (path: {})", path.display());
    CliExitCode::NotImplemented
}

/// Resolve the configuration.
///
/// Without an explicit path, `aegis.json` in the current directory is loaded.
/// Only a genuinely missing file ([`ErrorKind::NotFound`]) falls back to
/// [`Config::default`], which is validated; every other error is propagated.
/// With an explicit path the file is always loaded, so a missing file is an
/// error even when it is named `aegis.json`.
fn load_config(path: Option<&Path>) -> Result<Config, String> {
    if let Some(path) = path {
        return Config::load(path).map_err(|error| error.to_string());
    }

    match Config::load(Config::DEFAULT_FILE_NAME) {
        Ok(config) => Ok(config),
        Err(ConfigError::Read { source, .. }) if source.kind() == ErrorKind::NotFound => {
            let config = Config::default();
            config.validate().map_err(|error| error.to_string())?;
            Ok(config)
        }
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind as ClapErrorKind;

    #[test]
    fn exit_code_values_are_stable() {
        assert_eq!(CliExitCode::Success.code(), 0);
        assert_eq!(CliExitCode::Error.code(), 1);
        assert_eq!(CliExitCode::Usage.code(), 2);
        assert_eq!(CliExitCode::NotImplemented.code(), 3);
        assert_eq!(CliExitCode::ThreatDetected.code(), 4);
    }

    #[test]
    fn parses_version_subcommand() {
        let cli = Cli::try_parse_from(["aegis", "version"]).expect("version should parse");
        assert!(matches!(cli.command, Command::Version));
        assert_eq!(cli.config, None);
    }

    #[test]
    fn parses_config_check_subcommand() {
        let cli =
            Cli::try_parse_from(["aegis", "config", "check"]).expect("config check should parse");
        assert!(matches!(
            cli.command,
            Command::Config {
                command: ConfigCommand::Check
            }
        ));
    }

    #[test]
    fn parses_scan_with_path() {
        let cli = Cli::try_parse_from(["aegis", "scan", "samples"]).expect("scan should parse");
        match cli.command {
            Command::Scan { path } => assert_eq!(path, PathBuf::from("samples")),
            other => panic!("expected scan command, got {other:?}"),
        }
    }

    #[test]
    fn rejects_scan_without_path() {
        let error = Cli::try_parse_from(["aegis", "scan"]).expect_err("scan requires a path");
        assert_eq!(error.kind(), ClapErrorKind::MissingRequiredArgument);
        assert_eq!(error.exit_code(), i32::from(CliExitCode::Usage.code()));
    }

    #[test]
    fn rejects_unknown_subcommand() {
        let error = Cli::try_parse_from(["aegis", "frobnicate"])
            .expect_err("unknown subcommand should be rejected");
        assert_eq!(error.kind(), ClapErrorKind::InvalidSubcommand);
        assert_eq!(error.exit_code(), i32::from(CliExitCode::Usage.code()));
    }

    #[test]
    fn parses_explicit_config_before_subcommand() {
        let cli = Cli::try_parse_from(["aegis", "--config", "custom.json", "version"])
            .expect("explicit config should parse");
        assert_eq!(cli.config, Some(PathBuf::from("custom.json")));
        assert!(matches!(cli.command, Command::Version));
    }

    #[test]
    fn parses_global_config_after_subcommand() {
        let cli = Cli::try_parse_from(["aegis", "version", "--config", "custom.json"])
            .expect("global config should parse after the subcommand");
        assert_eq!(cli.config, Some(PathBuf::from("custom.json")));
    }

    #[test]
    fn run_version_succeeds() {
        let cli = Cli::try_parse_from(["aegis", "version"]).expect("version should parse");
        assert_eq!(run(cli.command, &Config::default()), CliExitCode::Success);
    }

    #[test]
    fn run_scan_reports_not_implemented() {
        let cli = Cli::try_parse_from(["aegis", "scan", "samples"]).expect("scan should parse");
        assert_eq!(
            run(cli.command, &Config::default()),
            CliExitCode::NotImplemented
        );
    }

    #[test]
    fn run_config_check_succeeds_with_defaults() {
        let cli =
            Cli::try_parse_from(["aegis", "config", "check"]).expect("config check should parse");
        assert_eq!(run(cli.command, &Config::default()), CliExitCode::Success);
    }

    #[test]
    fn load_config_reads_an_explicit_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("custom.json");
        std::fs::write(&path, r#"{"log_level": "debug"}"#).expect("write configuration");

        let config = load_config(Some(&path)).expect("explicit configuration should load");
        assert_eq!(config.log_level, aegis_common::LogLevel::Debug);
    }

    #[test]
    fn load_config_rejects_a_missing_explicit_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("missing.json");

        let error =
            load_config(Some(&path)).expect_err("a missing explicit configuration is an error");
        assert!(error.contains("missing.json"), "unexpected error: {error}");
    }

    #[test]
    fn load_config_rejects_a_missing_explicit_default_named_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join(Config::DEFAULT_FILE_NAME);

        let error =
            load_config(Some(&path)).expect_err("a missing explicit aegis.json is still an error");
        assert!(error.contains("aegis.json"), "unexpected error: {error}");
    }

    #[test]
    fn load_config_rejects_a_malformed_explicit_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("broken.json");
        std::fs::write(&path, "{ not json").expect("write configuration");

        let error = load_config(Some(&path)).expect_err("a malformed configuration is an error");
        assert!(error.contains("broken.json"), "unexpected error: {error}");
    }
}
