//! Command-line interface for Aegis AV.

use std::fmt::Write as _;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aegis_common::logging::{self, LoggingGuard};
use aegis_common::{Config, ConfigError, FileReport, ScanStatus, Severity, Verdict};
use aegis_scanner::ScanReport;
use clap::{Parser, Subcommand};

/// Process exit codes used by the CLI.
///
/// The numeric values are part of the CLI contract, so scripts can tell a
/// usage error apart from a runtime failure, an unimplemented command or a
/// detected threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)] // `Usage` and `NotImplemented` are reserved, documented codes.
enum CliExitCode {
    /// The command completed successfully.
    Success = 0,
    /// A runtime error, such as an invalid or unreadable configuration.
    Error = 1,
    /// Reserved for clap usage errors (invalid arguments). Never produced directly.
    Usage = 2,
    /// The command is recognized but not implemented yet.
    NotImplemented = 3,
    /// A scanned file was classified malicious.
    ThreatDetected = 4,
    /// The scan was incomplete (skipped or partially analyzed files) and
    /// nothing malicious was found.
    Incomplete = 5,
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
        Command::Scan { path } => scan(&path, config),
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

/// Scan a path and print the per-file report plus a summary.
fn scan(path: &Path, config: &Config) -> CliExitCode {
    tracing::info!(path = %path.display(), "scan requested");

    let engine = match aegis_detection::default_engine(config) {
        Ok(engine) => engine,
        Err(error) => {
            eprintln!(
                "failed to initialize detection engine: {}",
                sanitize(&error.to_string())
            );
            return CliExitCode::Error;
        }
    };

    let report = match aegis_scanner::scan_path(path, config, &engine) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("scan failed: {}", sanitize(&error.to_string()));
            return CliExitCode::Error;
        }
    };

    print!("{}", render_report(&report));
    exit_code_for(&report)
}

/// Map a scan report to the documented exit code.
///
/// Priority: a malicious detection (`4`) wins over an incomplete scan (`5`),
/// which wins over success (`0`).
fn exit_code_for(report: &ScanReport) -> CliExitCode {
    if report.has_malicious() {
        CliExitCode::ThreatDetected
    } else if report.has_incomplete() {
        CliExitCode::Incomplete
    } else {
        CliExitCode::Success
    }
}

/// Render the per-file report and summary printed by `aegis scan`.
fn render_report(report: &ScanReport) -> String {
    let mut output = String::new();
    for file in &report.files {
        render_file(&mut output, file);
    }

    let mut malicious = 0usize;
    let mut suspicious = 0usize;
    let mut clean = 0usize;
    let mut unknown = 0usize;
    let mut incomplete = 0usize;
    for file in &report.files {
        match file.verdict {
            Verdict::Malicious => malicious = malicious.saturating_add(1),
            Verdict::Suspicious => suspicious = suspicious.saturating_add(1),
            Verdict::Clean => clean = clean.saturating_add(1),
            Verdict::Unknown => unknown = unknown.saturating_add(1),
        }
        if file.status != ScanStatus::Complete {
            incomplete = incomplete.saturating_add(1);
        }
    }

    let _ = writeln!(
        output,
        "summary: {} file(s), {malicious} malicious, {suspicious} suspicious, {clean} clean, {unknown} unknown, {incomplete} incomplete",
        report.files.len()
    );
    if report.excluded_reparse_points > 0 {
        let _ = writeln!(
            output,
            "excluded reparse points: {}",
            report.excluded_reparse_points
        );
    }
    for warning in &report.warnings {
        let _ = writeln!(output, "warning: {}", sanitize(warning));
    }
    output
}

/// Render one file report.
fn render_file(output: &mut String, file: &FileReport) {
    let _ = writeln!(
        output,
        "{}: {} / {}",
        sanitize(&file.path.display().to_string()),
        status_label(file.status),
        verdict_label(file.verdict)
    );
    if let Some(size) = file.size {
        let _ = writeln!(output, "  size: {size} bytes");
    }
    if let Some(digest) = &file.sha256 {
        let _ = writeln!(output, "  sha256: {digest}");
    }
    for detection in &file.detections {
        let _ = writeln!(
            output,
            "  detection: {} [{}] severity={} confidence={} ({}) - {}",
            sanitize(&detection.name),
            source_label(detection.source),
            severity_label(detection.severity),
            detection.confidence.get(),
            sanitize(&detection.rule_id),
            sanitize(&detection.description)
        );
    }
    for error in &file.errors {
        let _ = writeln!(output, "  error: {}", sanitize(error));
    }
}

/// Escape control and format characters in untrusted text.
///
/// Paths, detection names, descriptions and error messages can be derived from
/// attacker-controlled files. Raw control characters would let them rewrite
/// the terminal (escape sequences, carriage returns, bidirectional overrides),
/// so they are rendered in their escaped form instead.
fn sanitize(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() || is_format_control(ch) {
            output.extend(ch.escape_debug());
        } else {
            output.push(ch);
        }
    }
    output
}

/// Bidirectional and zero-width format characters that can reorder or hide
/// terminal output.
fn is_format_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

fn status_label(status: ScanStatus) -> &'static str {
    match status {
        ScanStatus::Complete => "complete",
        ScanStatus::Partial => "partial",
        ScanStatus::Skipped => "skipped",
    }
}

fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Clean => "clean",
        Verdict::Suspicious => "suspicious",
        Verdict::Malicious => "malicious",
        Verdict::Unknown => "unknown",
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn source_label(source: aegis_common::DetectionSource) -> &'static str {
    match source {
        aegis_common::DetectionSource::Hash => "hash",
        aegis_common::DetectionSource::Yara => "yara",
        aegis_common::DetectionSource::Heuristic => "heuristic",
    }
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
        assert_eq!(CliExitCode::Incomplete.code(), 5);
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

    fn report_file(status: ScanStatus, verdict: Verdict) -> FileReport {
        FileReport {
            path: PathBuf::from("sample.bin"),
            sha256: None,
            size: Some(3),
            status,
            verdict,
            detections: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn report(files: Vec<FileReport>) -> ScanReport {
        ScanReport {
            files,
            excluded_reparse_points: 0,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn exit_code_priority_is_malicious_then_incomplete_then_success() {
        let clean = report(vec![report_file(ScanStatus::Complete, Verdict::Clean)]);
        assert_eq!(exit_code_for(&clean), CliExitCode::Success);

        let suspicious = report(vec![report_file(ScanStatus::Complete, Verdict::Suspicious)]);
        assert_eq!(exit_code_for(&suspicious), CliExitCode::Success);

        let empty = report(Vec::new());
        assert_eq!(exit_code_for(&empty), CliExitCode::Success);

        let skipped = report(vec![report_file(ScanStatus::Skipped, Verdict::Unknown)]);
        assert_eq!(exit_code_for(&skipped), CliExitCode::Incomplete);

        let partial = report(vec![report_file(ScanStatus::Partial, Verdict::Unknown)]);
        assert_eq!(exit_code_for(&partial), CliExitCode::Incomplete);

        let malicious = report(vec![report_file(ScanStatus::Complete, Verdict::Malicious)]);
        assert_eq!(exit_code_for(&malicious), CliExitCode::ThreatDetected);

        let malicious_and_incomplete = report(vec![
            report_file(ScanStatus::Skipped, Verdict::Unknown),
            report_file(ScanStatus::Complete, Verdict::Malicious),
        ]);
        assert_eq!(
            exit_code_for(&malicious_and_incomplete),
            CliExitCode::ThreatDetected,
            "a malicious detection must win over an incomplete scan"
        );
    }

    #[test]
    fn rendered_report_contains_status_verdict_and_summary() {
        let mut malicious = report_file(ScanStatus::Complete, Verdict::Malicious);
        malicious.detections = vec![aegis_common::Detection {
            rule_id: "test:rule".to_owned(),
            name: "Test.Rule".to_owned(),
            severity: Severity::High,
            confidence: aegis_common::Confidence::new(80),
            source: aegis_common::DetectionSource::Yara,
            description: "mock detection".to_owned(),
        }];
        let skipped = report_file(ScanStatus::Skipped, Verdict::Unknown);
        let rendered = render_report(&report(vec![malicious, skipped]));

        assert!(rendered.contains("complete / malicious"), "{rendered}");
        assert!(rendered.contains("skipped / unknown"), "{rendered}");
        assert!(
            rendered.contains("detection: Test.Rule [yara]"),
            "{rendered}"
        );
        assert!(
            rendered.contains("summary: 2 file(s), 1 malicious"),
            "{rendered}"
        );
        assert!(rendered.contains("1 incomplete"), "{rendered}");
    }

    #[test]
    fn run_scan_of_a_missing_path_is_an_error() {
        // Give the engine a real database and manifest, so the only possible
        // failure left is the missing scan path itself.
        let dir = tempfile::tempdir().expect("temporary directory");
        let database = dir.path().join("signatures.db");
        let manifest = aegis_detection::bootstrap::sidecar_manifest_path(&database);
        aegis_signatures::SignatureDatabaseBuilder::new("test-1", "tests")
            .build_with_manifest(&database, &manifest)
            .expect("build signature database");
        let config = Config {
            signature_db: Some(database),
            ..Config::default()
        };

        let missing = dir.path().join("does-not-exist");
        assert!(!missing.exists(), "the scan path must really be missing");
        let cli = Cli::try_parse_from([
            std::ffi::OsString::from("aegis"),
            std::ffi::OsString::from("scan"),
            missing.into_os_string(),
        ])
        .expect("scan should parse");
        assert_eq!(run(cli.command, &config), CliExitCode::Error);
    }

    #[test]
    fn sanitize_escapes_control_and_format_characters() {
        assert_eq!(sanitize("\u{1b}[31mred"), "\\u{1b}[31mred");
        assert_eq!(sanitize("line\nbreak"), "line\\nbreak");
        assert_eq!(sanitize("carriage\rreturn"), "carriage\\rreturn");
        assert_eq!(sanitize("nul\0byte"), "nul\\0byte");
        assert_eq!(sanitize("bidi\u{202e}override"), "bidi\\u{202e}override");
        assert_eq!(
            sanitize("plain/path/file.txt"),
            "plain/path/file.txt",
            "ordinary text must be left untouched"
        );
    }

    #[test]
    fn rendered_report_escapes_untrusted_strings() {
        let mut file = report_file(ScanStatus::Partial, Verdict::Unknown);
        file.path = PathBuf::from("evil\u{1b}[2J.bin");
        file.errors.push("bad\nline".to_owned());
        file.detections = vec![aegis_common::Detection {
            rule_id: "rule\u{1b}]0;title".to_owned(),
            name: "Name\nInjected".to_owned(),
            severity: Severity::High,
            confidence: aegis_common::Confidence::new(80),
            source: aegis_common::DetectionSource::Yara,
            description: "desc\0with nul".to_owned(),
        }];

        let rendered = render_report(&report(vec![file]));
        assert!(!rendered.contains('\u{1b}'), "raw ESC leaked: {rendered}");
        assert!(!rendered.contains('\0'), "raw NUL leaked: {rendered}");
        assert!(rendered.contains("Name\\nInjected"), "{rendered}");
        assert!(rendered.contains("bad\\nline"), "{rendered}");
        assert!(rendered.contains("evil\\u{1b}[2J.bin"), "{rendered}");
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
