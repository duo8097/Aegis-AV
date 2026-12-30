//! Command-line interface for Aegis AV.
//!
//! The CLI wires the M2 scanner pipeline together: it loads the configuration,
//! resolves quick/full/custom scan targets, applies exclusions, consults the
//! scan cache and, when asked, quarantines eligible detections. Quarantine
//! management (list/show/restore/purge) and audit verification live here too.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_common::audit::{AuditEvent, AuditLog};
use aegis_common::exclusions::ExclusionSet;
use aegis_common::logging::{self, LoggingGuard};
use aegis_common::win32::FileFingerprint;
use aegis_common::{
    Config, ConfigError, DetectionSource, FileReport, ScanStatus, Severity, Verdict,
};
use aegis_quarantine::restore::{purge, restore, RestoreOptions};
use aegis_quarantine::store::{QuarantineItem, QuarantineStatus, QuarantineStore};
use aegis_quarantine::{ProtectedPaths, QuarantineCandidate};
use aegis_scanner::{
    full_targets, quick_targets, walk, CachedEntry, ScanCache, WalkEntryKind, WalkOptions,
};
use clap::{Parser, Subcommand};
use serde_json::json;

/// Test-only escape hatch for the quarantine directory ACL check.
///
/// Debug builds honor `AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR=1` to skip the
/// private-directory verification and the privileged-source verification
/// (configuration file, signature database, YARA rules). It exists because a
/// test temp directory is owned by the test user and therefore can never pass
/// the SYSTEM/Administrators check. Release builds ignore it entirely.
const TEST_ALLOW_INSECURE_QUARANTINE_ENV: &str = "AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR";

/// File name of the DPAPI-protected quarantine master key inside `key_dir`.
const QUARANTINE_KEY_FILE: &str = "quarantine.key";

/// File name of the DPAPI-protected audit MAC key inside `key_dir`.
const AUDIT_KEY_FILE: &str = "audit.key";

/// Maximum directory depth inspected below a private directory.
const PRIVATE_TREE_MAX_DEPTH: usize = 8;

/// Maximum number of entries inspected below a private directory.
const PRIVATE_TREE_MAX_ENTRIES: usize = 100_000;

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
    /// be read; otherwise the built-in defaults apply. Elevated runs and
    /// scan/quarantine/audit commands never adopt the current directory's
    /// file: they require an explicit path that passes the protected-location
    /// verification, and fail closed otherwise.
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

    /// Scan files and directories for threats.
    Scan(ScanArgs),

    /// Inspect and manage quarantined files.
    Quarantine {
        /// Quarantine action to perform.
        #[command(subcommand)]
        command: QuarantineCommand,
    },

    /// Inspect the security audit log.
    Audit {
        /// Audit action to perform.
        #[command(subcommand)]
        command: AuditCommand,
    },
}

/// Actions available under `aegis config`.
#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Load, validate and print the configuration.
    Check,
}

/// Arguments of `aegis scan`.
///
/// Exactly one mode must be selected: a custom path (positional or repeated
/// `--path`), `--quick` or `--full`. The mode group is enforced by clap, so a
/// missing or contradictory mode is a usage error (exit code 2).
#[derive(Debug, clap::Args)]
#[command(group(
    clap::ArgGroup::new("scan-mode")
        .required(true)
        .multiple(true)
        .args(["quick", "full", "paths", "path"])
))]
struct ScanArgs {
    /// Files or directories to scan (custom mode).
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Additional path to scan; may be repeated (custom mode).
    #[arg(long = "path", value_name = "PATH")]
    path: Vec<PathBuf>,

    /// Scan the configured quick-scan targets.
    #[arg(long, conflicts_with_all = ["full", "paths", "path"])]
    quick: bool,

    /// Scan all fixed drives, or the configured full-scan roots.
    #[arg(long, conflicts_with_all = ["quick", "paths", "path"])]
    full: bool,

    /// Exclude paths matching PATTERN; repeatable and added on top of the
    /// configured exclusions.
    #[arg(long = "exclude", value_name = "PATTERN")]
    exclude: Vec<String>,

    /// Ignore the configured and command-line exclusions.
    #[arg(long, conflicts_with = "exclude")]
    no_exclusions: bool,

    /// Quarantine files that are malicious for a trusted reason.
    #[arg(long)]
    quarantine: bool,

    /// Resume an interrupted full scan.
    #[arg(long, conflicts_with_all = ["quick", "paths", "path"])]
    resume: bool,

    /// Write a JSON report to FILE.
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
}

/// Actions available under `aegis quarantine`.
#[derive(Debug, Subcommand)]
enum QuarantineCommand {
    /// List quarantined items.
    List,

    /// Show one quarantined item.
    Show {
        /// Quarantine item id.
        id: String,
    },

    /// Restore a quarantined item.
    Restore {
        /// Quarantine item id.
        id: String,
        /// Destination directory (required when the original directory is gone).
        #[arg(long, value_name = "DIR")]
        to: Option<PathBuf>,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },

    /// Permanently delete a quarantined item.
    Purge {
        /// Quarantine item id.
        id: String,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
}

/// Actions available under `aegis audit`.
#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Recompute the audit log hash chain.
    Verify,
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

    // Privileged runs (elevated, or any command that can quarantine) must
    // take their configuration and detection data from protected locations,
    // never from the current directory or a user-writable path; see
    // `load_config` and `verify_detection_sources`. If elevation cannot be
    // determined, the stricter path is taken.
    let elevated = aegis_common::win32::is_elevated().unwrap_or(true);
    let privileged = elevated || is_privileged_command(&cli.command);
    let config = match load_config(cli.config.as_deref(), privileged) {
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

    run(cli.command, &config, privileged).into()
}

/// Print the CLI version.
fn print_version() {
    println!("aegis {}", env!("CARGO_PKG_VERSION"));
}

/// Whether `command` performs a privileged operation even without elevation.
///
/// A scan can quarantine files (`--quarantine`, or `quarantine_on_detect` from
/// the configuration), and the signature database and YARA rules decide which
/// files count as malicious, so scans, quarantine and audit commands must take
/// their inputs from protected locations. `version` and `config check` only
/// print information; they are privileged when the process itself is
/// elevated, which [`main`] folds in.
fn is_privileged_command(command: &Command) -> bool {
    matches!(
        command,
        Command::Scan(_) | Command::Quarantine { .. } | Command::Audit { .. }
    )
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
fn run(command: Command, config: &Config, privileged: bool) -> CliExitCode {
    match command {
        Command::Version => {
            print_version();
            CliExitCode::Success
        }
        Command::Config {
            command: ConfigCommand::Check,
        } => config_check(config),
        Command::Scan(args) => scan(&args, config, privileged),
        Command::Quarantine { command } => quarantine_command(&command, config),
        Command::Audit {
            command: AuditCommand::Verify,
        } => audit_verify(config),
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

// ---------------------------------------------------------------------------
// Scan pipeline
// ---------------------------------------------------------------------------

/// How one report entry was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryOutcome {
    /// The file was scanned in this run.
    Scanned,
    /// A valid scan-cache entry was reused.
    Cached,
    /// The path matched an exclusion and was not scanned.
    Excluded,
}

/// One file-level entry of a scan run.
#[derive(Debug)]
struct ScannedEntry {
    /// Path the entry is about.
    path: PathBuf,
    /// How the entry was produced.
    outcome: EntryOutcome,
    /// The file report, except for excluded paths.
    report: Option<FileReport>,
    /// Matching exclusion pattern, for excluded paths.
    exclusion: Option<String>,
}

impl ScannedEntry {
    /// Wrap a scanned (or skipped) file report.
    fn from_report(report: FileReport) -> Self {
        Self {
            path: report.path.clone(),
            outcome: EntryOutcome::Scanned,
            report: Some(report),
            exclusion: None,
        }
    }
}

/// One successfully quarantined file.
#[derive(Debug)]
struct QuarantineRecord {
    /// Path the file was quarantined from.
    path: PathBuf,
    /// Quarantine item id.
    item_id: String,
}

/// Everything one `aegis scan` invocation produced.
#[derive(Debug, Default)]
struct ScanRun {
    /// Scan mode: `custom`, `quick` or `full`.
    mode: String,
    /// Requested roots.
    roots: Vec<PathBuf>,
    /// Active exclusion patterns.
    exclusions: Vec<String>,
    /// Per-pattern exclusion hit counts.
    exclusion_hits: BTreeMap<String, usize>,
    /// Per-file entries, sorted by path.
    entries: Vec<ScannedEntry>,
    /// Normalized paths already scanned in this run (case-insensitive on
    /// Windows), so overlapping roots never scan or quarantine one file twice.
    scanned_paths: HashSet<String>,
    /// Files quarantined during this run.
    quarantined: Vec<QuarantineRecord>,
    /// Informational notes.
    warnings: Vec<String>,
    /// A requested quarantine operation failed.
    quarantine_failed: bool,
    /// An explicitly requested custom root could not be scanned.
    root_failed: bool,
}

impl ScanRun {
    /// Whether any file was classified malicious.
    fn has_malicious(&self) -> bool {
        self.entries
            .iter()
            .filter_map(|entry| entry.report.as_ref())
            .any(|report| report.verdict == Verdict::Malicious)
    }

    /// Whether any file could not be fully analyzed.
    fn has_incomplete(&self) -> bool {
        self.entries
            .iter()
            .filter_map(|entry| entry.report.as_ref())
            .any(|report| report.status != ScanStatus::Complete)
    }

    /// Map the run to the documented exit code.
    ///
    /// Priority: a failed quarantine or an unscannable explicit root (`1`)
    /// wins over a malicious detection (`4`), which wins over an incomplete
    /// scan (`5`), which wins over success (`0`).
    fn exit_code(&self) -> CliExitCode {
        if self.quarantine_failed || self.root_failed {
            CliExitCode::Error
        } else if self.has_malicious() {
            CliExitCode::ThreatDetected
        } else if self.has_incomplete() {
            CliExitCode::Incomplete
        } else {
            CliExitCode::Success
        }
    }
}

/// Counters rendered in the summary line and the JSON report.
#[derive(Debug, Default, Clone, Copy)]
struct RunSummary {
    files: usize,
    malicious: usize,
    suspicious: usize,
    clean: usize,
    unknown: usize,
    incomplete: usize,
    excluded: usize,
    cached: usize,
}

/// Aggregate the counters of a run.
fn summarize(run: &ScanRun) -> RunSummary {
    let mut summary = RunSummary::default();
    for entry in &run.entries {
        summary.files = summary.files.saturating_add(1);
        if entry.exclusion.is_some() {
            summary.excluded = summary.excluded.saturating_add(1);
        }
        if entry.outcome == EntryOutcome::Cached {
            summary.cached = summary.cached.saturating_add(1);
        }
        if let Some(report) = &entry.report {
            match report.verdict {
                Verdict::Malicious => summary.malicious = summary.malicious.saturating_add(1),
                Verdict::Suspicious => summary.suspicious = summary.suspicious.saturating_add(1),
                Verdict::Clean => summary.clean = summary.clean.saturating_add(1),
                Verdict::Unknown => summary.unknown = summary.unknown.saturating_add(1),
            }
            if report.status != ScanStatus::Complete {
                summary.incomplete = summary.incomplete.saturating_add(1);
            }
        }
    }
    summary
}

/// Shared, read-only inputs of a scan.
struct ScanInputs<'a> {
    config: &'a Config,
    exclusions: &'a ExclusionSet,
    engine: &'a aegis_detection::DetectionEngine,
    signature_version: String,
    content_inputs_hash: String,
}

/// Run `aegis scan`.
fn scan(args: &ScanArgs, config: &Config, privileged: bool) -> CliExitCode {
    match run_scan(args, config, privileged) {
        Ok(run) => {
            print!("{}", render_run(&run));
            if let Some(path) = &args.report {
                if let Err(error) = write_json_report(path, &run) {
                    eprintln!("{error}");
                    return CliExitCode::Error;
                }
            }
            run.exit_code()
        }
        Err(error) => {
            eprintln!("scan failed: {}", sanitize(&error));
            CliExitCode::Error
        }
    }
}

/// Execute a scan and return its full result.
fn run_scan(args: &ScanArgs, config: &Config, privileged: bool) -> Result<ScanRun, String> {
    // Fail closed before any detector reads data: a user-writable signature
    // database or rules directory would decide which files are malicious
    // (and therefore quarantined).
    if privileged {
        verify_detection_sources(config)?;
    }

    let (mode, roots) = resolve_scan_roots(args, config)?;

    let patterns = exclusion_patterns(args, config);
    let exclusions = ExclusionSet::compile(&patterns)
        .map_err(|error| format!("invalid exclusion pattern: {error}"))?;

    let engine = aegis_detection::default_engine(config).map_err(|error| {
        format!(
            "failed to initialize the detection engine: {}",
            sanitize(&error.to_string())
        )
    })?;

    let mut cache = open_scan_cache(config);

    let inputs = ScanInputs {
        config,
        exclusions: &exclusions,
        engine: &engine,
        signature_version: signature_db_version(config),
        content_inputs_hash: content_inputs_hash(config),
    };

    let mut run = ScanRun {
        mode: mode.to_owned(),
        roots,
        exclusions: exclusions.patterns().to_vec(),
        ..ScanRun::default()
    };

    run.warnings.extend(exclusions.warnings().iter().cloned());
    if args.resume {
        run.warnings.push(
            "--resume: completed files are reused from the scan cache; the directory walk restarts"
                .to_owned(),
        );
    }
    if run.roots.is_empty() {
        run.warnings
            .push("no scan targets were resolved".to_owned());
    }

    let roots = run.roots.clone();
    for root in &roots {
        scan_root(root, mode == "custom", &inputs, &mut cache, &mut run);
    }
    // Release the cache connection before quarantine opens the same state
    // database, so the two writers cannot contend on a SQLite lock.
    drop(cache);

    run.entries
        .sort_by(|left, right| left.path.cmp(&right.path));

    quarantine_detections(args, config, &mut run);

    Ok(run)
}

/// Resolve the scan mode and its roots.
fn resolve_scan_roots(
    args: &ScanArgs,
    config: &Config,
) -> Result<(&'static str, Vec<PathBuf>), String> {
    if args.quick {
        let targets = quick_targets(config)
            .map_err(|error| format!("failed to resolve quick-scan targets: {error}"))?;
        return Ok((
            "quick",
            dedup_roots(targets.into_iter().map(|target| target.path).collect()),
        ));
    }
    if args.full {
        let targets = full_targets(config)
            .map_err(|error| format!("failed to resolve full-scan targets: {error}"))?;
        return Ok((
            "full",
            dedup_roots(targets.into_iter().map(|target| target.path).collect()),
        ));
    }

    let mut roots = args.paths.clone();
    roots.extend(args.path.iter().cloned());
    Ok(("custom", dedup_paths(roots)))
}

/// Drop exact duplicates while preserving order.
///
/// On Windows the comparison is case-insensitive: `C:\Temp\a.txt` and
/// `c:\temp\A.TXT` are the same file.
fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    paths
        .into_iter()
        .filter(|path| seen.insert(path_key(path)))
        .collect()
}

/// Drop duplicates and roots that are already covered by another root.
///
/// Used for generated target lists (quick/full), where a target nested inside
/// another one would otherwise be walked twice.
fn dedup_roots(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let paths = dedup_paths(paths);
    paths
        .iter()
        .enumerate()
        .filter(|(index, path)| {
            !paths
                .iter()
                .enumerate()
                .any(|(other_index, other)| other_index != *index && path_starts_with(path, other))
        })
        .map(|(_, path)| path.clone())
        .collect()
}

/// Normalized identity of a path for duplicate detection.
///
/// Components are compared case-insensitively on Windows, where the file
/// system is case-insensitive; the separator marker keeps `C:\data` distinct
/// from `C:\data2`.
fn path_key(path: &Path) -> String {
    let mut key = String::new();
    for component in path.components() {
        let text = component.as_os_str().to_string_lossy();
        if cfg!(windows) {
            key.push_str(&text.to_ascii_lowercase());
        } else {
            key.push_str(&text);
        }
        key.push('|');
    }
    key
}

/// Configured exclusions plus `--exclude`, unless `--no-exclusions` is set.
fn exclusion_patterns(args: &ScanArgs, config: &Config) -> Vec<String> {
    if args.no_exclusions {
        return Vec::new();
    }
    let mut patterns = config.exclusions.clone();
    patterns.extend(args.exclude.iter().cloned());
    patterns
}

/// Open the scan cache, warning instead of failing when it is unavailable.
///
/// The cache is an optimization: an unreadable or locked state database must
/// never turn a scan into a failure or a false clean. It is also only as
/// trustworthy as its location: both the data directory root and the
/// database file itself must be private, because a user-planted
/// `aegis-state.db` could carry a forged "clean" row for a file the new
/// signature database would now catch. Nothing here mutates the tree — a
/// read-only scan never repairs ACLs, it only declines to use the cache.
fn open_scan_cache(config: &Config) -> Option<ScanCache> {
    let path = config.state_db_path();
    if !insecure_private_directory_allowed() {
        // The root holds every private child; a user-owned root could
        // rename or swap them between the per-directory checks below and
        // the database open.
        if let Err(error) = aegis_common::win32::verify_private_directory(&config.data_dir) {
            eprintln!(
                "warning: scan cache disabled: the data directory {} is not private ({error}); run an elevated quarantine command to provision it",
                config.data_dir.display()
            );
            return None;
        }
    }
    if let Some(parent) = path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            eprintln!(
                "warning: cannot create the scan-cache directory {}: {error}",
                parent.display()
            );
            return None;
        }
        if !insecure_private_directory_allowed() {
            if let Err(error) = aegis_common::win32::verify_private_directory(parent) {
                eprintln!(
                    "warning: scan cache disabled: the state directory {} is not private ({error}); run an elevated quarantine command to provision it",
                    parent.display()
                );
                return None;
            }
        }
    }
    if !insecure_private_directory_allowed() && path.exists() {
        // The file decides what later scans may believe; it must be as
        // private as the directory holding it.
        if let Err(error) = aegis_common::win32::verify_private_path(&path) {
            eprintln!(
                "warning: scan cache disabled: the database {} is not private ({error}); run an elevated quarantine command to provision it",
                path.display()
            );
            return None;
        }
    }
    match ScanCache::open(&path, config.cache_ttl_days) {
        Ok(cache) => Some(cache),
        Err(error) => {
            eprintln!(
                "warning: scan cache unavailable ({}); every file is scanned: {error}",
                path.display()
            );
            None
        }
    }
}

/// Version marker of the signature database for cache invalidation.
///
/// The sidecar manifest changes whenever the database does (it carries the
/// database hash and version), so hashing its bytes is a stable version
/// without re-parsing the manifest format here.
fn signature_db_version(config: &Config) -> String {
    let database = config.signature_db_path();
    let manifest = aegis_detection::bootstrap::sidecar_manifest_path(&database);
    match std::fs::read(&manifest) {
        Ok(bytes) => aegis_scanner::hash_bytes(&bytes).to_hex(),
        Err(_) => "missing-manifest".to_owned(),
    }
}

/// Bounds for hashing the YARA rule tree.
///
/// They mirror the loader bounds in `aegis-detection::yara` (which are not
/// public): the hash then covers exactly the rule text the engine can load,
/// and a huge rules directory cannot make cache initialization read unbounded
/// data.
const MAX_RULE_HASH_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RULE_HASH_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RULE_HASH_FILES: usize = 4096;
const MAX_RULE_HASH_DEPTH: usize = 32;

/// Hash of the non-database engine inputs (engine version, YARA rule files).
///
/// The whole rule tree is covered, not just the top-level directory listing:
/// a changed rule file - or a rule file in a subdirectory - changes the hash
/// and therefore invalidates cached verdicts.
fn content_inputs_hash(config: &Config) -> String {
    let mut material = format!("aegis-cli/{}", env!("CARGO_PKG_VERSION"));
    if let Some(rules) = config.yara_rules_path() {
        let _ = write!(material, "|yara:{}", rules.display());
        hash_rule_tree(&rules, &mut material);
    }
    aegis_scanner::hash_bytes(material.as_bytes()).to_hex()
}

/// Append the relative path and contents of every loadable rule file.
///
/// The tree is walked without following reparse points and bounded like the
/// YARA loader (depth, file count, per-file and total bytes). Fields are
/// length-prefixed before hashing, so concatenated files cannot be confused
/// with a different split of the same bytes. Files the loader would reject are
/// represented by a marker instead of their contents, so the hash stays
/// deterministic and bounded while still changing when the ruleset changes.
fn hash_rule_tree(rules: &Path, material: &mut String) {
    // Follow a linked rules root once: the loader reads through it too.
    let root = rules.canonicalize().unwrap_or_else(|_| rules.to_path_buf());
    let options = WalkOptions {
        follow_links: false,
        max_depth: MAX_RULE_HASH_DEPTH,
    };
    let entries = match walk(&root, &options) {
        Ok(entries) => entries,
        Err(error) => {
            let _ = write!(material, "|yara-error:{}", sanitize(&error.to_string()));
            return;
        }
    };

    let mut payload: Vec<u8> = Vec::new();
    let mut files = 0usize;
    for entry in entries {
        if entry.kind != WalkEntryKind::File || !is_rule_file(&entry.path) {
            continue;
        }
        if files >= MAX_RULE_HASH_FILES {
            append_hash_field(&mut payload, b"rule-file-limit");
            break;
        }
        files = files.saturating_add(1);

        let relative = entry.path.strip_prefix(&root).unwrap_or(&entry.path);
        let used = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        let remaining = MAX_RULE_HASH_TOTAL_BYTES.saturating_sub(used);
        let limit = remaining.min(MAX_RULE_HASH_FILE_BYTES);
        let relative = relative.as_os_str().to_string_lossy();
        match read_bounded_rule(&entry.path, limit) {
            Ok(bytes) => {
                append_hash_field(&mut payload, b"rule");
                append_hash_field(&mut payload, relative.as_bytes());
                append_hash_field(&mut payload, &bytes);
            }
            Err(BoundedRuleRead::TooLarge(size)) => {
                // The loader refuses an oversized ruleset, so the engine would
                // not start; record the fact and stop reading.
                append_hash_field(&mut payload, b"rule-too-large");
                append_hash_field(&mut payload, relative.as_bytes());
                append_hash_field(&mut payload, size.to_string().as_bytes());
                break;
            }
            Err(BoundedRuleRead::Io(error)) => {
                append_hash_field(&mut payload, b"rule-unreadable");
                append_hash_field(&mut payload, relative.as_bytes());
                append_hash_field(&mut payload, error.to_string().as_bytes());
            }
        }
    }
    append_hash_field(&mut payload, b"end");
    let _ = write!(
        material,
        "|rule-tree:{}",
        aegis_scanner::hash_bytes(&payload).to_hex()
    );
}

/// Append one length-prefixed field to a hash payload.
fn append_hash_field(payload: &mut Vec<u8>, field: &[u8]) {
    payload.extend_from_slice(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_le_bytes());
    payload.extend_from_slice(field);
}

/// Whether `path` names a YARA rule file (`.yar`/`.yara`, case-insensitive).
fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("yar") || extension.eq_ignore_ascii_case("yara")
        })
}

/// Why a bounded rule-file read failed.
enum BoundedRuleRead {
    /// The file is larger than the remaining budget.
    TooLarge(u64),
    /// The file could not be read.
    Io(std::io::Error),
}

/// Read at most `limit` bytes of a rule file.
fn read_bounded_rule(path: &Path, limit: u64) -> Result<Vec<u8>, BoundedRuleRead> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(BoundedRuleRead::Io)?;
    let metadata = file.metadata().map_err(BoundedRuleRead::Io)?;
    if metadata.len() > limit {
        return Err(BoundedRuleRead::TooLarge(metadata.len()));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(BoundedRuleRead::Io)?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > limit {
        return Err(BoundedRuleRead::TooLarge(read));
    }
    Ok(bytes)
}

/// Component-aware path prefix test, case-insensitive on Windows.
///
/// [`Path::starts_with`] is component-aware but case-sensitive; Windows paths
/// are not, so `C:\ProgramData\Aegis` and `c:\programdata\aegis` must compare
/// equal.
fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    let mut path_components = path.components();
    for prefix_component in prefix.components() {
        let Some(path_component) = path_components.next() else {
            return false;
        };
        let equal = if cfg!(windows) {
            path_component
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&prefix_component.as_os_str().to_string_lossy())
        } else {
            path_component == prefix_component
        };
        if !equal {
            return false;
        }
    }
    true
}

/// Whether `path` is inside Aegis's own data directory (always excluded).
fn is_internal_path(config: &Config, path: &Path) -> bool {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    path_starts_with(&absolute, &config.data_dir)
}

/// First exclusion matching `path`, direct or inherited from an excluded
/// directory.
fn matched_exclusion(
    exclusions: &ExclusionSet,
    excluded_dirs: &[(PathBuf, String)],
    path: &Path,
) -> Option<String> {
    if let Some(pattern) = exclusions.matched_pattern(path) {
        return Some(pattern.to_owned());
    }
    excluded_dirs
        .iter()
        .find(|(directory, _)| path_starts_with(path, directory))
        .map(|(_, pattern)| pattern.clone())
}

/// Record one excluded path and bump its pattern's hit counter.
fn record_excluded(run: &mut ScanRun, path: &Path, pattern: &str) {
    tracing::info!(path = %path.display(), pattern, "exclusion matched");
    let hits = run.exclusion_hits.entry(pattern.to_owned()).or_insert(0);
    *hits = hits.saturating_add(1);
    run.entries.push(ScannedEntry {
        path: path.to_path_buf(),
        outcome: EntryOutcome::Excluded,
        report: None,
        exclusion: Some(pattern.to_owned()),
    });
}

/// Walk one root and scan every non-excluded file.
fn scan_root(
    root: &Path,
    custom_mode: bool,
    inputs: &ScanInputs<'_>,
    cache: &mut Option<ScanCache>,
    run: &mut ScanRun,
) {
    if is_internal_path(inputs.config, root) {
        run.warnings.push(format!(
            "skipping {}: inside the Aegis data directory",
            root.display()
        ));
        return;
    }

    let options = WalkOptions {
        follow_links: inputs.config.follow_links,
        ..WalkOptions::default()
    };
    let entries = match walk(root, &options) {
        Ok(entries) => entries,
        Err(error) => {
            let message = format!(
                "cannot scan {}: {}",
                root.display(),
                sanitize(&error.to_string())
            );
            run.warnings.push(message);
            run.entries.push(ScannedEntry::from_report(skipped_report(
                root,
                None,
                "root could not be walked".to_owned(),
            )));
            if custom_mode {
                run.root_failed = true;
            }
            return;
        }
    };

    let mut root_kind: Option<WalkEntryKind> = None;
    let mut excluded_dirs: Vec<(PathBuf, String)> = Vec::new();

    for entry in entries {
        if entry.path == root && root_kind.is_none() {
            root_kind = Some(entry.kind.clone());
        }
        if is_internal_path(inputs.config, &entry.path) {
            continue;
        }
        if let Some(pattern) = matched_exclusion(inputs.exclusions, &excluded_dirs, &entry.path) {
            record_excluded(run, &entry.path, &pattern);
            if entry.kind == WalkEntryKind::Directory {
                excluded_dirs.push((entry.path, pattern));
            }
            continue;
        }
        match entry.kind {
            WalkEntryKind::File => scan_file_entry(&entry.path, inputs, cache, run),
            WalkEntryKind::Directory => {}
            WalkEntryKind::ExcludedReparsePoint => run
                .warnings
                .push(format!("excluded reparse point: {}", entry.path.display())),
            WalkEntryKind::Unreadable(reason) => run.entries.push(ScannedEntry::from_report(
                skipped_report(&entry.path, None, reason),
            )),
            WalkEntryKind::DepthLimit => {
                run.entries.push(ScannedEntry::from_report(skipped_report(
                    &entry.path,
                    None,
                    format!(
                        "directory exceeds the depth limit ({}); contents not scanned",
                        aegis_scanner::walk::DEFAULT_MAX_DEPTH
                    ),
                )))
            }
        }
    }

    // An explicitly requested root that produced nothing scannable must not
    // look like a successful empty scan.
    match root_kind {
        Some(WalkEntryKind::ExcludedReparsePoint) => {
            run.entries.push(ScannedEntry::from_report(skipped_report(
                root,
                None,
                "root is a reparse point excluded by the walk policy".to_owned(),
            )));
        }
        Some(
            WalkEntryKind::File
            | WalkEntryKind::Directory
            | WalkEntryKind::Unreadable(_)
            | WalkEntryKind::DepthLimit,
        ) => {}
        None => run.entries.push(ScannedEntry::from_report(skipped_report(
            root,
            None,
            "not a regular file".to_owned(),
        ))),
    }
}

/// Scan one file, reusing or updating the scan cache when possible.
fn scan_file_entry(
    path: &Path,
    inputs: &ScanInputs<'_>,
    cache: &mut Option<ScanCache>,
    run: &mut ScanRun,
) {
    // Overlapping roots (or a file reachable through two spellings of the same
    // path) must yield exactly one entry: a second entry would trigger a second
    // quarantine attempt that fails and turns the run into exit code 1.
    if !run.scanned_paths.insert(path_key(path)) {
        return;
    }

    let fingerprint = fingerprint_of(path);
    let mut cached: Option<CachedEntry> = None;
    if let (Some(scan_cache), Some(identity)) = (cache.as_ref(), fingerprint.as_ref()) {
        match scan_cache.lookup(path, identity) {
            Ok(entry) => cached = entry,
            Err(error) => run.warnings.push(format!(
                "scan cache lookup failed for {}: {}",
                path.display(),
                sanitize(&error.to_string())
            )),
        }
    }

    if let Some(entry) = cached {
        if entry.content_inputs_hash == inputs.content_inputs_hash {
            if entry.signature_db_version == inputs.signature_version {
                run.entries.push(ScannedEntry {
                    path: path.to_path_buf(),
                    outcome: EntryOutcome::Cached,
                    report: Some(cached_report(path, &entry)),
                    exclusion: None,
                });
                return;
            }

            // The signature database changed: re-run digest detectors on the
            // cached digest without rereading the file.
            let outcome = inputs.engine.scan_digest(path, entry.sha256);
            if outcome.digest_recheck_failed() {
                // The hash re-check failed structurally (detector error,
                // panic, truncation, no digest-capable detectors): a failure
                // must not look like "checked, nothing found". The stale
                // entry is invalidated and the file is fully rescanned below
                // instead of being re-stamped with the new database version.
                if let Some(scan_cache) = cache.as_mut() {
                    if let Err(error) = scan_cache.invalidate(path) {
                        run.warnings.push(format!(
                            "scan cache invalidation failed for {}: {}",
                            path.display(),
                            sanitize(&error.to_string())
                        ));
                    }
                }
            } else if outcome.verdict == Verdict::Malicious {
                let report = FileReport {
                    path: path.to_path_buf(),
                    sha256: Some(entry.sha256),
                    size: None,
                    status: outcome.status,
                    verdict: outcome.verdict,
                    detections: outcome.detections,
                    errors: outcome.errors,
                };
                store_cache(cache, &report, fingerprint.as_ref(), inputs, run);
                run.entries.push(ScannedEntry::from_report(report));
                return;
            } else if entry.verdict == Verdict::Malicious {
                // The old verdict may have come from a removed hash signature;
                // rescan instead of trusting a stale malicious verdict.
                if let Some(scan_cache) = cache.as_mut() {
                    if let Err(error) = scan_cache.invalidate(path) {
                        run.warnings.push(format!(
                            "scan cache invalidation failed for {}: {}",
                            path.display(),
                            sanitize(&error.to_string())
                        ));
                    }
                }
            } else {
                // Non-hash detections stay valid: their inputs did not change.
                // The refreshed verdict is the stronger of the old and the
                // digest re-check result: a signature update must never turn a
                // suspicious finding into a clean report.
                let rechecked_detections = outcome.detections.len();
                let mut detections: Vec<_> = entry
                    .detections
                    .iter()
                    .filter(|detection| detection.source != DetectionSource::Hash)
                    .cloned()
                    .collect();
                detections.extend(outcome.detections);
                let refreshed = CachedEntry {
                    verdict: refreshed_verdict(
                        entry.verdict,
                        outcome.verdict,
                        rechecked_detections,
                    ),
                    detections,
                    signature_db_version: inputs.signature_version.clone(),
                    scanned_at: unix_now(),
                    ..entry
                };
                if let (Some(scan_cache), Some(identity)) = (cache.as_mut(), fingerprint.as_ref()) {
                    if let Err(error) =
                        scan_cache.store_with_fingerprint(path, identity, &refreshed)
                    {
                        run.warnings.push(format!(
                            "scan cache store failed for {}: {}",
                            path.display(),
                            sanitize(&error.to_string())
                        ));
                    }
                }
                run.entries.push(ScannedEntry {
                    path: path.to_path_buf(),
                    outcome: EntryOutcome::Cached,
                    report: Some(cached_report(path, &refreshed)),
                    exclusion: None,
                });
                return;
            }
        } else if let Some(scan_cache) = cache.as_mut() {
            // Rule/engine inputs changed: the cached verdict cannot be reused.
            if let Err(error) = scan_cache.invalidate(path) {
                run.warnings.push(format!(
                    "scan cache invalidation failed for {}: {}",
                    path.display(),
                    sanitize(&error.to_string())
                ));
            }
        }
    }

    match aegis_scanner::scan_path(path, inputs.config, inputs.engine) {
        Ok(report) => {
            for file in report.files {
                store_cache(cache, &file, fingerprint.as_ref(), inputs, run);
                run.entries.push(ScannedEntry::from_report(file));
            }
            for warning in report.warnings {
                run.warnings.push(warning);
            }
        }
        Err(error) => run.entries.push(ScannedEntry::from_report(skipped_report(
            path,
            None,
            format!("scan failed: {error}"),
        ))),
    }
}

/// Build a report from a cached entry.
fn cached_report(path: &Path, entry: &CachedEntry) -> FileReport {
    FileReport {
        path: path.to_path_buf(),
        sha256: Some(entry.sha256),
        size: None,
        status: ScanStatus::Complete,
        verdict: entry.verdict,
        detections: entry.detections.clone(),
        errors: Vec::new(),
    }
}

/// Store a completed report in the cache; incomplete results are never stored.
fn store_cache(
    cache: &mut Option<ScanCache>,
    report: &FileReport,
    fingerprint: Option<&FileFingerprint>,
    inputs: &ScanInputs<'_>,
    run: &mut ScanRun,
) {
    let Some(entry) = CachedEntry::from_complete_report(
        report,
        inputs.signature_version.clone(),
        inputs.content_inputs_hash.clone(),
        unix_now(),
    ) else {
        return;
    };
    if let Some(scan_cache) = cache.as_mut() {
        let result = match fingerprint {
            Some(identity) => scan_cache.store_with_fingerprint(&report.path, identity, &entry),
            None => scan_cache.store(&report.path, &entry),
        };
        if let Err(error) = result {
            run.warnings.push(format!(
                "scan cache store failed for {}: {}",
                report.path.display(),
                sanitize(&error.to_string())
            ));
        }
    }
}

/// File identity for the scan cache, or `None` when it cannot be read.
fn fingerprint_of(path: &Path) -> Option<FileFingerprint> {
    let file = std::fs::File::open(path).ok()?;
    aegis_common::win32::file_fingerprint(&file).ok()
}

/// The destination as it resolves on disk, for the confirmation prompt.
///
/// The prompt must show where the file will really land: a junction inside
/// the chosen directory would otherwise be printed as if the file returned
/// to the directory the user named.
fn canonical_display_path(path: &Path) -> PathBuf {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return path.to_path_buf();
    };
    match std::fs::canonicalize(parent) {
        Ok(canonical) => canonical.join(name),
        Err(_) => path.to_path_buf(),
    }
}

/// Unix timestamp, or 0 when the clock is before the epoch.
fn unix_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// A report for a file that was not analyzed at all.
fn skipped_report(path: &Path, size: Option<u64>, error: String) -> FileReport {
    FileReport {
        path: path.to_path_buf(),
        sha256: None,
        size,
        status: ScanStatus::Skipped,
        verdict: Verdict::Unknown,
        detections: Vec::new(),
        errors: vec![error],
    }
}

/// Warning when the quarantine store exceeds the configured size threshold.
///
/// The size check is advisory: an unreadable objects directory is ignored
/// rather than turned into a scan failure.
fn quarantine_size_warning(config: &Config, store: &QuarantineStore) -> Option<String> {
    let total = store.total_size().ok()?;
    if total <= config.quarantine_warn_bytes {
        return None;
    }
    Some(format!(
        "quarantine store holds {total} byte(s), above the configured warning threshold of {}; consider purging old items",
        config.quarantine_warn_bytes
    ))
}

/// Print the quarantine size warning, if any.
fn warn_quarantine_size(config: &Config, store: &QuarantineStore) {
    if let Some(warning) = quarantine_size_warning(config, store) {
        eprintln!("warning: {warning}");
    }
}

/// Quarantine eligible detections when asked to.
///
/// Runs after the scan so a clean scan never needs the quarantine directory or
/// keys. A failure is recorded (and makes the exit code 1) instead of aborting
/// the already-finished scan.
fn quarantine_detections(args: &ScanArgs, config: &Config, run: &mut ScanRun) {
    if !(args.quarantine || config.quarantine_on_detect) {
        return;
    }

    let candidates: Vec<QuarantineCandidate> = run
        .entries
        .iter()
        .filter_map(|entry| entry.report.as_ref())
        .filter_map(|report| QuarantineCandidate::try_new(report).ok())
        .collect();
    if candidates.is_empty() {
        return;
    }

    let (mut store, mut audit) = match (open_store(config), open_audit(config)) {
        (Ok(store), Ok(audit)) => (store, audit),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("quarantine failed: {error}");
            run.quarantine_failed = true;
            return;
        }
    };

    let protected = ProtectedPaths::for_config(config);
    for candidate in candidates {
        let path = candidate.original_path().to_path_buf();
        // Audit intent first: if it cannot be written durably, do not act.
        if let Err(error) = audit.append(&AuditEvent::QuarantineIntent {
            original_path: path.display().to_string(),
            sha256: candidate.sha256().to_hex(),
        }) {
            eprintln!(
                "quarantine refused for {}: the audit record could not be written: {error}",
                path.display()
            );
            run.quarantine_failed = true;
            continue;
        }
        match store.quarantine(&candidate, &protected) {
            Ok(item_id) => {
                if let Err(error) = audit.append(&AuditEvent::Quarantined {
                    item_id: item_id.clone(),
                    original_path: path.display().to_string(),
                    sha256: candidate.sha256().to_hex(),
                }) {
                    eprintln!("quarantine succeeded but its audit record failed: {error}");
                    run.quarantine_failed = true;
                }
                run.quarantined.push(QuarantineRecord { path, item_id });
            }
            Err(error) => {
                eprintln!("quarantine failed for {}: {error}", path.display());
                run.quarantine_failed = true;
            }
        }
    }

    if let Some(warning) = quarantine_size_warning(config, &store) {
        run.warnings.push(warning);
    }
}

// ---------------------------------------------------------------------------
// Quarantine commands
// ---------------------------------------------------------------------------

/// Run `aegis quarantine ...`.
fn quarantine_command(command: &QuarantineCommand, config: &Config) -> CliExitCode {
    let result = match command {
        QuarantineCommand::List => quarantine_list(config),
        QuarantineCommand::Show { id } => quarantine_show(config, id),
        QuarantineCommand::Restore { id, to, yes } => {
            quarantine_restore(config, id, to.as_deref(), *yes)
        }
        QuarantineCommand::Purge { id, yes } => quarantine_purge(config, id, *yes),
    };
    match result {
        Ok(()) => CliExitCode::Success,
        Err(error) => {
            eprintln!("{error}");
            CliExitCode::Error
        }
    }
}

/// `aegis quarantine list`.
fn quarantine_list(config: &Config) -> Result<(), String> {
    let store = open_store(config)?;
    let items = store
        .list()
        .map_err(|error| format!("failed to list quarantined items: {error}"))?;
    if items.is_empty() {
        println!("no quarantined items");
        return Ok(());
    }
    for item in &items {
        println!(
            "{} {} {} {} {}",
            item.id,
            quarantine_status_label(item.status),
            item.sha256,
            item.size,
            sanitize(&item.original_path.display().to_string())
        );
    }
    warn_quarantine_size(config, &store);
    Ok(())
}

/// `aegis quarantine show <id>`.
fn quarantine_show(config: &Config, id: &str) -> Result<(), String> {
    let store = open_store(config)?;
    let item = store
        .get(id)
        .map_err(|error| format!("failed to read quarantine item {id}: {error}"))?;
    print_item(&item);
    Ok(())
}

/// Print one item with labelled fields.
fn print_item(item: &QuarantineItem) {
    println!("id: {}", item.id);
    println!("status: {}", quarantine_status_label(item.status));
    println!(
        "original path: {}",
        sanitize(&item.original_path.display().to_string())
    );
    println!("sha256: {}", item.sha256);
    println!("size: {}", item.size);
    println!("quarantined at: {}", item.quarantined_at);
    println!("detections: {}", sanitize(&item.detection_summary));
}

/// Human label of a quarantine status.
fn quarantine_status_label(status: QuarantineStatus) -> &'static str {
    match status {
        QuarantineStatus::Active => "active",
        QuarantineStatus::Restored => "restored",
        QuarantineStatus::Purged => "purged",
    }
}

/// `aegis quarantine restore <id> [--to DIR] [--yes]`.
fn quarantine_restore(
    config: &Config,
    id: &str,
    to: Option<&Path>,
    yes: bool,
) -> Result<(), String> {
    if let Some(destination) = to {
        if !destination.is_dir() {
            return Err(format!(
                "--to {} is not an existing directory",
                destination.display()
            ));
        }
    }

    let mut store = open_store(config)?;
    let item = store
        .get(id)
        .map_err(|error| format!("failed to read quarantine item {id}: {error}"))?;

    // Show what is being restored and where, not just the opaque id. The
    // destination is shown as it resolves on disk: the chosen directory may
    // contain a junction, and confirming the spelling the user typed would
    // confirm something different from what actually happens.
    let destination = match to {
        Some(directory) => match item.original_path.file_name() {
            Some(name) => directory.join(name),
            None => directory.to_path_buf(),
        },
        None => item.original_path.clone(),
    };
    let shown_destination = canonical_display_path(&destination);
    if !yes {
        let prompt = format!(
            "Restore quarantine item {id}?\n  original path: {}\n  detections: {}\n  destination: {}\n[y/N] ",
            sanitize(&item.original_path.display().to_string()),
            sanitize(&item.detection_summary),
            sanitize(&shown_destination.display().to_string()),
        );
        if !confirm(&prompt)? {
            return Err("restore aborted: no confirmation".to_owned());
        }
    }

    // Open the audit log before acting: an unusable audit key must refuse the
    // restore instead of letting it happen unrecorded.
    let mut audit = open_audit(config)?;
    let protected = ProtectedPaths::for_config(config);
    let options = RestoreOptions {
        destination: to.map(Path::to_path_buf),
        confirmed: true,
    };
    // Audit intent first: if it cannot be written durably, do not act.
    audit
        .append(&AuditEvent::RestoreIntent {
            item_id: id.to_owned(),
        })
        .map_err(|error| {
            format!("restore refused: the audit record could not be written: {error}")
        })?;
    let outcome = restore(&mut store, id, &options, &protected)
        .map_err(|error| format!("restore failed: {error}"))?;
    println!(
        "restored {id} to {}",
        sanitize(&outcome.destination.display().to_string())
    );
    audit
        .append(&AuditEvent::Restored {
            item_id: id.to_owned(),
            destination: outcome.destination.display().to_string(),
        })
        .map_err(|error| format!("restore succeeded but its audit record failed: {error}"))?;
    warn_quarantine_size(config, &store);
    Ok(())
}

/// `aegis quarantine purge <id> [--yes]`.
fn quarantine_purge(config: &Config, id: &str, yes: bool) -> Result<(), String> {
    if !yes && !confirm(&format!("Permanently purge quarantine item {id}? [y/N] "))? {
        return Err("purge aborted: no confirmation".to_owned());
    }
    let mut store = open_store(config)?;
    let mut audit = open_audit(config)?;
    // Audit intent first: if it cannot be written durably, do not act.
    audit
        .append(&AuditEvent::PurgeIntent {
            item_id: id.to_owned(),
        })
        .map_err(|error| {
            format!("purge refused: the audit record could not be written: {error}")
        })?;
    purge(&mut store, id, true).map_err(|error| format!("purge failed: {error}"))?;
    println!("purged {id}");
    audit
        .append(&AuditEvent::Purged {
            item_id: id.to_owned(),
        })
        .map_err(|error| format!("purge succeeded but its audit record failed: {error}"))?;
    warn_quarantine_size(config, &store);
    Ok(())
}

/// Ask the user for confirmation on stdin; non-interactive input declines.
fn confirm(prompt: &str) -> Result<bool, String> {
    print!("{prompt}");
    std::io::stdout()
        .flush()
        .map_err(|error| format!("failed to write the prompt: {error}"))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| format!("failed to read the confirmation: {error}"))?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Prepare and verify the quarantine directory, then open the store.
fn open_store(config: &Config) -> Result<QuarantineStore, String> {
    prepare_quarantine_directory(config)?;
    // The master key lives here: it must be private before anything is
    // written, exactly like the quarantine directory.
    ensure_private_directory(&config.key_dir(), &config.data_dir)?;
    // The state database holds the quarantine index and the scan cache; a
    // user-writable copy could hide malware from later scans.
    if let Some(state_dir) = config.state_db_path().parent() {
        ensure_private_directory(state_dir, &config.data_dir)?;
    }
    let key = QuarantineStore::load_or_create_master_key(&quarantine_key_path(config))
        .map_err(|error| format!("failed to load the quarantine key: {error}"))?;
    QuarantineStore::open(&config.quarantine_dir(), &config.state_db_path(), key)
        .map_err(|error| format!("failed to open the quarantine store: {error}"))
}

/// Open the audit log with the DPAPI-protected key from `key_dir`.
fn open_audit(config: &Config) -> Result<AuditLog, String> {
    // Provision the root first: it owns the DACL every child below it
    // inherits, and a user-owned root could replace `keys` or `audit`
    // between the checks.
    ensure_private_directory(&config.data_dir, &config.data_dir)?;
    ensure_private_directory(&config.key_dir(), &config.data_dir)?;
    ensure_private_directory(&config.audit_dir(), &config.data_dir)?;
    let key = AuditLog::load_or_create_key(&audit_key_path(config))
        .map_err(|error| format!("failed to load the audit key: {error}"))?;
    AuditLog::open(&config.audit_dir(), &key)
        .map_err(|error| format!("failed to open the audit log: {error}"))
}

/// Path of the DPAPI-protected quarantine master key.
fn quarantine_key_path(config: &Config) -> PathBuf {
    config.key_dir().join(QUARANTINE_KEY_FILE)
}

/// Path of the DPAPI-protected audit MAC key.
fn audit_key_path(config: &Config) -> PathBuf {
    config.key_dir().join(AUDIT_KEY_FILE)
}

/// Create the quarantine directory, ensure it is private, then probe it.
///
/// The probe file is only written after the ACL is verified, so an insecure
/// directory never receives data.
fn prepare_quarantine_directory(config: &Config) -> Result<(), String> {
    // The data directory root holds every private child: it is provisioned
    // first, so a user-owned root cannot swap the directories this command
    // is about to trust.
    ensure_private_directory(&config.data_dir, &config.data_dir)?;
    let dir = config.quarantine_dir();
    ensure_private_directory(&dir, &config.data_dir)?;

    let probe = dir.join(format!(".aegis-write-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"aegis") {
        Ok(()) => {
            if let Err(error) = std::fs::remove_file(&probe) {
                eprintln!(
                    "warning: failed to remove the quarantine probe file {}: {error}",
                    probe.display()
                );
            }
        }
        Err(error) => return Err(private_dir_error(&error, &dir)),
    }
    Ok(())
}

/// Create `path` and make sure only SYSTEM and Administrators can write to it.
///
/// `path` must be inside `data_dir`; `/reset` and every other ACL mutation are
/// refused elsewhere. The directory is created if needed, a redirected
/// (junction/reparse) path is rejected, its owner and DACL are restricted to
/// SYSTEM/Administrators with `icacls` (reset, grant, set owner, remove
/// inheritance last so the path stays re-openable for the pin re-check), and
/// the result is verified with `win32::verify_private_path`.
/// Existing children are then inspected too: a standard user can pre-create
/// `Aegis\{keys,state,audit,quarantine}` and plant files with explicit ACEs
/// before the first elevated run. Restricting the DACL requires administrator
/// privileges, which the error message states.
///
/// Debug builds honor [`TEST_ALLOW_INSECURE_QUARANTINE_ENV`] for the test
/// suite, which runs in user-owned temp directories; release builds ignore it.
fn ensure_private_directory(path: &Path, data_dir: &Path) -> Result<(), String> {
    // Refuse before creating anything: a caller-supplied path outside the data
    // directory must not get a single directory created under it, and a
    // redirected path must be rejected before `create_dir_all` follows it and
    // provisions a tree through a junction (never mutate — especially never
    // `/reset` — outside Aegis's own data directory).
    if !path_is_within(path, data_dir) {
        return Err(format!(
            "refusing to provision {}: it is outside Aegis's data directory {}",
            path.display(),
            data_dir.display()
        ));
    }
    reject_redirected_path(path)?;

    std::fs::create_dir_all(path).map_err(|error| private_dir_error(&error, path))?;

    if insecure_private_directory_allowed() {
        // Loud on purpose: this disables a security control and must never be
        // used outside the test suite.
        eprintln!(
            "WARNING: private directory ACL verification is DISABLED by {TEST_ALLOW_INSECURE_QUARANTINE_ENV} (debug build only). Never use this outside tests."
        );
        return Ok(());
    }

    reject_redirected_path(path)?;

    restrict_directory_acl(path, data_dir)?;

    match aegis_common::win32::verify_private_path(path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            return Err(format!(
                "Aegis requires administrator privileges: the directory {} is not private ({error})",
                path.display()
            ));
        }
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            eprintln!(
                "warning: directory ACL verification is not supported on this platform ({})",
                path.display()
            );
            return Ok(());
        }
        Err(error) => {
            return Err(format!(
                "failed to verify the private directory {}: {error}",
                path.display()
            ));
        }
    }

    secure_existing_children(path)?;
    // Re-check after the mutations: a junction swapped in during provisioning
    // is detected before the caller trusts the result.
    reject_redirected_path(path)
}

/// Whether `path` is lexically or canonically inside `root`.
fn path_is_within(path: &Path, root: &Path) -> bool {
    let normalized = |value: &Path| -> Vec<String> {
        std::path::absolute(value)
            .unwrap_or_else(|_| value.to_path_buf())
            .components()
            .map(|component| component.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect()
    };
    let path_components = normalized(path);
    let root_components = normalized(root);
    !root_components.is_empty()
        && path_components.len() >= root_components.len()
        && path_components[..root_components.len()] == root_components[..]
}

/// Reject a target whose path or any ancestor is a reparse point.
///
/// The platform check lives in [`aegis_common::win32`]; this wrapper only
/// formats its error.
fn reject_redirected_path(path: &Path) -> Result<(), String> {
    aegis_common::win32::reject_redirected_path(path)
        .map_err(|error| format!("refusing to use {}: {error}", path.display()))
}
/// Compare two paths the way Windows does: case-insensitively, ignoring the
/// `\\?\` verbatim prefix and trailing separators.
///
/// Non-ASCII characters are compared exactly (only ASCII case is folded), so an
/// unusual spelling is treated as a mismatch and rejected, never accepted.
#[cfg(test)]
fn same_windows_path(left: &Path, right: &Path) -> bool {
    normalize_for_comparison(left).eq_ignore_ascii_case(&normalize_for_comparison(right))
}

/// Strip the verbatim prefix and trailing separators from a path for display
/// and comparison. No filesystem access happens here.
#[cfg(test)]
fn normalize_for_comparison(path: &Path) -> String {
    let text = path.as_os_str().to_string_lossy();
    let text = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        text.into_owned()
    };
    text.trim_end_matches(['\\', '/']).to_owned()
}

/// Whether `path` is a symlink, junction or any other reparse point.
///
/// Uses metadata that does not follow the link, so a junction is detected
/// instead of being resolved to its target.
fn is_reparse_point(path: &Path) -> Result<bool, String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // FILE_ATTRIBUTE_REPARSE_POINT: set for junctions, symlinks and mount
        // points, which `is_symlink` alone does not always report.
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(true);
        }
    }
    Ok(metadata.file_type().is_symlink())
}

/// Inspect and secure the entries that already exist below `root`.
///
/// Runs only after `root` itself is private. Every pre-existing child could
/// have been planted by a standard user before the first elevated run, keeping
/// an explicit ACE that the directory restriction does not remove. Each entry
/// is verified and, if needed, reset to inherit the now-private parent; one
/// that still fails is refused. Reparse points are never followed and never
/// deleted: they fail closed so no user data is lost. Nothing outside `root`
/// is touched.
fn secure_existing_children(root: &Path) -> Result<(), String> {
    let canonical_root = std::fs::canonicalize(root).map_err(|error| {
        format!(
            "failed to canonicalize the private directory {}: {error}",
            root.display()
        )
    })?;
    let mut pending: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut inspected: usize = 0;

    while let Some((directory, depth)) = pending.pop() {
        // Re-check right before descending: the directory could have been
        // swapped for a junction after it was queued.
        let canonical = std::fs::canonicalize(&directory)
            .map_err(|error| format!("failed to inspect {}: {error}", directory.display()))?;
        if !canonical.starts_with(&canonical_root) {
            return Err(format!(
                "refusing to use {}: {} resolves outside it to {}",
                root.display(),
                directory.display(),
                canonical.display()
            ));
        }
        if is_reparse_point(&directory)? {
            return Err(format!(
                "refusing to use {}: {} is a reparse point (junction or symlink); inspect and remove it",
                root.display(),
                directory.display()
            ));
        }

        let entries = std::fs::read_dir(&directory).map_err(|error| {
            format!(
                "failed to inspect the contents of {}: {error}",
                directory.display()
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "failed to inspect the contents of {}: {error}",
                    directory.display()
                )
            })?;
            inspected = inspected.saturating_add(1);
            if inspected > PRIVATE_TREE_MAX_ENTRIES {
                return Err(format!(
                    "refusing to secure {}: more than {PRIVATE_TREE_MAX_ENTRIES} entries exist below it; inspect it manually",
                    root.display()
                ));
            }
            let path = entry.path();
            if is_reparse_point(&path)? {
                return Err(format!(
                    "refusing to use {}: {} is a reparse point (junction or symlink); inspect and remove it",
                    root.display(),
                    path.display()
                ));
            }

            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;

            match aegis_common::win32::verify_private_path(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::Unsupported => return Ok(()),
                Err(_) => {
                    repair_plausible_child(root, &canonical_root, &path)?;
                }
            }

            if metadata.is_dir() {
                let next_depth = depth.saturating_add(1);
                if next_depth > PRIVATE_TREE_MAX_DEPTH {
                    return Err(format!(
                        "refusing to secure {}: {} is nested deeper than {PRIVATE_TREE_MAX_DEPTH} levels; inspect it manually",
                        root.display(),
                        path.display()
                    ));
                }
                pending.push((path, next_depth));
            }
        }
    }
    Ok(())
}

/// Reset a child that failed verification so it inherits the private parent.
///
/// Refuses first when the reset could affect something outside `root`: a
/// reparse point or hard link could make `icacls` change another object's ACL.
fn repair_plausible_child(root: &Path, canonical_root: &Path, path: &Path) -> Result<(), String> {
    if is_reparse_point(path)? {
        return Err(format!(
            "refusing to use {}: {} became a reparse point; inspect and remove it",
            root.display(),
            path.display()
        ));
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
    if !canonical.starts_with(canonical_root) {
        return Err(format!(
            "refusing to use {}: {} resolves outside it to {}",
            root.display(),
            path.display(),
            canonical.display()
        ));
    }
    #[cfg(windows)]
    {
        let links = aegis_common::win32::hard_link_count(path)
            .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
        if links > 1 {
            return Err(format!(
                "refusing to repair {}: it has {links} hard links, so an ACL reset could affect a file outside {}; inspect and remove it",
                path.display(),
                root.display()
            ));
        }
    }

    reset_path_acl(path, canonical_root).map_err(|error| {
        format!(
            "refusing to use {}: failed to reset the ACL of {}: {error}; inspect and remove it",
            root.display(),
            path.display()
        )
    })?;
    aegis_common::win32::verify_private_path(path).map_err(|error| {
        format!(
            "refusing to use {}: {} is still not private after resetting its ACL ({error}); inspect and remove it",
            root.display(),
            path.display()
        )
    })
}

/// Reset an entry's ACL to inherit from its parent.
#[cfg(windows)]
fn reset_path_acl(path: &Path, allowed_root: &Path) -> Result<(), String> {
    aegis_common::win32::reset_path_acl(path, Some(allowed_root))
        .map_err(|error| format!("failed to reset the ACL of {}: {error}", path.display()))
}

/// ACL reset is a no-op on platforms without `icacls`.
#[cfg(not(windows))]
fn reset_path_acl(_path: &Path, _allowed_root: &Path) -> Result<(), String> {
    Ok(())
}

/// Restrict a directory to SYSTEM and Administrators.
///
/// The icacls sequence lives in [`aegis_common::win32::apply_private_dacl`] so
/// tests and production cannot drift apart.
fn restrict_directory_acl(path: &Path, allowed_root: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        aegis_common::win32::apply_private_dacl(path, Some(allowed_root)).map_err(|error| {
            format!(
                "Aegis requires administrator privileges to restrict the ACL of {}: {error}",
                path.display()
            )
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (path, allowed_root);
        Ok(())
    }
}
/// Map a directory error to a clear message, elevating permission problems.
fn private_dir_error(error: &std::io::Error, dir: &Path) -> String {
    if error.kind() == ErrorKind::PermissionDenied {
        format!(
            "Aegis requires administrator privileges: cannot use the private directory {}: {error}",
            dir.display()
        )
    } else {
        format!(
            "failed to prepare the private directory {}: {error}",
            dir.display()
        )
    }
}

/// Whether the test-only ACL bypass is active (debug builds only).
fn insecure_private_directory_allowed() -> bool {
    if !cfg!(debug_assertions) {
        return false;
    }
    std::env::var_os(TEST_ALLOW_INSECURE_QUARANTINE_ENV)
        .is_some_and(|value| !value.is_empty() && value.to_str() != Some("0"))
}

// ---------------------------------------------------------------------------
// Audit command
// ---------------------------------------------------------------------------

/// Run `aegis audit verify`.
fn audit_verify(config: &Config) -> CliExitCode {
    match run_audit_verify(config) {
        Ok(()) => CliExitCode::Success,
        Err(error) => {
            eprintln!("audit verification failed: {error}");
            CliExitCode::Error
        }
    }
}

/// Verify the whole audit chain.
fn run_audit_verify(config: &Config) -> Result<(), String> {
    // Provision the root first (it holds both private children below), then
    // the audit directory itself: a user-owned `audit` directory could carry
    // a forged chain that `AuditLog::verify` would happily validate with a
    // key the caller already trusts.
    ensure_private_directory(&config.data_dir, &config.data_dir)?;
    ensure_private_directory(&config.key_dir(), &config.data_dir)?;
    ensure_private_directory(&config.audit_dir(), &config.data_dir)?;
    let key = AuditLog::load_or_create_key(&audit_key_path(config))
        .map_err(|error| format!("failed to load the audit key: {error}"))?;
    let verification = AuditLog::verify(&config.audit_dir(), &key)
        .map_err(|error| format!("audit chain verification failed: {error}"))?;
    println!(
        "audit chain verified: {} record(s), last sequence {}",
        verification.records, verification.last_sequence
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// Render the per-file report, quarantine actions, exclusions and summary.
fn render_run(run: &ScanRun) -> String {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "scan mode: {} ({} root(s))",
        run.mode,
        run.roots.len()
    );
    for root in &run.roots {
        let _ = writeln!(output, "  root: {}", sanitize(&root.display().to_string()));
    }

    for entry in &run.entries {
        match (&entry.report, &entry.exclusion) {
            (Some(report), _) => {
                render_file(&mut output, report);
                if entry.outcome == EntryOutcome::Cached {
                    let _ = writeln!(output, "  cache: reused a complete scan-cache entry");
                }
            }
            (None, Some(pattern)) => {
                let _ = writeln!(
                    output,
                    "{}: excluded (pattern: {})",
                    sanitize(&entry.path.display().to_string()),
                    sanitize(pattern)
                );
            }
            (None, None) => {}
        }
    }

    for record in &run.quarantined {
        let _ = writeln!(
            output,
            "quarantined: {} -> item {}",
            sanitize(&record.path.display().to_string()),
            record.item_id
        );
    }

    let summary = summarize(run);
    let _ = writeln!(
        output,
        "summary: {} file(s), {} malicious, {} suspicious, {} clean, {} unknown, {} incomplete, {} excluded, {} cached",
        summary.files,
        summary.malicious,
        summary.suspicious,
        summary.clean,
        summary.unknown,
        summary.incomplete,
        summary.excluded,
        summary.cached
    );

    for (pattern, hits) in &run.exclusion_hits {
        let _ = writeln!(output, "exclusion: {} -> {hits} hit(s)", sanitize(pattern));
    }
    for warning in &run.warnings {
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

/// Render the JSON report.
fn report_json(run: &ScanRun) -> serde_json::Value {
    let summary = summarize(run);
    let files: Vec<serde_json::Value> = run.entries.iter().map(entry_json).collect();
    json!({
        "mode": run.mode,
        "roots": run.roots.iter().map(|root| root.display().to_string()).collect::<Vec<_>>(),
        "exclusions": run.exclusions,
        "exclusion_hits": run.exclusion_hits,
        "files": files,
        "quarantined": run
            .quarantined
            .iter()
            .map(|record| json!({
                "path": record.path.display().to_string(),
                "item_id": record.item_id,
            }))
            .collect::<Vec<_>>(),
        "warnings": run.warnings,
        "summary": {
            "files": summary.files,
            "malicious": summary.malicious,
            "suspicious": summary.suspicious,
            "clean": summary.clean,
            "unknown": summary.unknown,
            "incomplete": summary.incomplete,
            "excluded": summary.excluded,
            "cached": summary.cached,
        },
    })
}

/// Render one entry of the JSON report.
fn entry_json(entry: &ScannedEntry) -> serde_json::Value {
    match (&entry.report, &entry.exclusion) {
        (Some(report), _) => json!({
            "path": report.path.display().to_string(),
            "status": status_label(report.status),
            "verdict": verdict_label(report.verdict),
            "sha256": report.sha256.map(|digest| digest.to_hex()),
            "size": report.size,
            "cached": entry.outcome == EntryOutcome::Cached,
            "detections": report.detections,
            "errors": report.errors,
        }),
        (None, Some(pattern)) => json!({
            "path": entry.path.display().to_string(),
            "status": "excluded",
            "exclusion": pattern,
        }),
        (None, None) => json!({
            "path": entry.path.display().to_string(),
            "status": "unknown",
        }),
    }
}

/// Write the JSON report to `path`.
fn write_json_report(path: &Path, run: &ScanRun) -> Result<(), String> {
    let json = report_json(run);
    let text = serde_json::to_string_pretty(&json)
        .map_err(|error| format!("failed to render the JSON report: {error}"))?;
    std::fs::write(path, format!("{text}\n")).map_err(|error| {
        format!(
            "failed to write the JSON report to {}: {error}",
            path.display()
        )
    })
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

/// Rank of a verdict, strongest last: Malicious > Suspicious > Unknown > Clean.
fn verdict_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Clean => 0,
        Verdict::Unknown => 1,
        Verdict::Suspicious => 2,
        Verdict::Malicious => 3,
    }
}

/// The stronger of two verdicts; a cache refresh must never downgrade one.
fn stronger_verdict(left: Verdict, right: Verdict) -> Verdict {
    if verdict_rank(left) >= verdict_rank(right) {
        left
    } else {
        right
    }
}

/// Verdict for a digest-only cache refresh.
///
/// A digest re-check cannot prove a file clean: with no new detections it
/// returns `Unknown`. The previous verdict stays valid because the content
/// detectors' inputs did not change, so it is kept instead of caching
/// `Unknown` as a complete result.
fn refreshed_verdict(previous: Verdict, recheck: Verdict, recheck_detections: usize) -> Verdict {
    if recheck_detections == 0 && recheck == Verdict::Unknown {
        previous
    } else {
        stronger_verdict(previous, recheck)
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

fn source_label(source: DetectionSource) -> &'static str {
    match source {
        DetectionSource::Hash => "hash",
        DetectionSource::Yara => "yara",
        DetectionSource::Heuristic => "heuristic",
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Resolve the configuration.
///
/// Without an explicit path, `aegis.json` in the current directory is loaded.
/// Only a genuinely missing file ([`ErrorKind::NotFound`]) falls back to
/// [`Config::default`], which is validated; every other error is propagated.
/// With an explicit path the file is always loaded, so a missing file is an
/// error even when it is named `aegis.json`.
///
/// A privileged run (elevated, or any scan/quarantine/audit command) never
/// adopts the current directory's file and only reads configuration from a
/// protected location; it fails closed with an explanation otherwise. See
/// [`resolve_config`] for the testable form of these rules.
fn load_config(path: Option<&Path>, privileged: bool) -> Result<Config, String> {
    resolve_config(path, Path::new(Config::DEFAULT_FILE_NAME), privileged)
}

/// [`load_config`] with the default file path injected.
///
/// Keeping the current-directory path as a parameter lets the tests exercise
/// the privileged auto-load rules without changing the process working
/// directory, which is shared by every test in the binary.
fn resolve_config(
    explicit: Option<&Path>,
    default_file: &Path,
    privileged: bool,
) -> Result<Config, String> {
    if let Some(path) = explicit {
        let config = Config::load(path).map_err(|error| error.to_string())?;
        if privileged {
            verify_trusted_source("configuration file", path)?;
        }
        return Ok(config);
    }

    // An attacker-prepared directory can contain `aegis.json`; a privileged
    // run must never adopt it silently, because the file decides where the
    // quarantine store, the log and the detection data live.
    if privileged && trusted_source_checks_enforced() && default_file.exists() {
        return Err(format!(
            "refusing to auto-load {} from the current directory for a privileged run (elevated, or scan/quarantine/audit); pass --config <PATH> with a file in a protected location (owned by SYSTEM or Administrators, without write access for other principals)",
            default_file.display()
        ));
    }

    match Config::load(default_file) {
        Ok(config) => Ok(config),
        Err(ConfigError::Read { source, .. }) if source.kind() == ErrorKind::NotFound => {
            let config = Config::default();
            config.validate().map_err(|error| error.to_string())?;
            Ok(config)
        }
        Err(error) => Err(error.to_string()),
    }
}

/// Whether privileged-source verification runs right now.
///
/// Debug builds honor [`TEST_ALLOW_INSECURE_QUARANTINE_ENV`] (loudly) so the
/// test suite can point privileged commands at user-owned temp directories;
/// release builds always enforce the checks.
fn trusted_source_checks_enforced() -> bool {
    if insecure_private_directory_allowed() {
        // Loud on purpose: this disables a security control and must never be
        // used outside the test suite.
        eprintln!(
            "WARNING: privileged source verification is DISABLED by {TEST_ALLOW_INSECURE_QUARANTINE_ENV} (debug build only). Never use this outside tests."
        );
        return false;
    }
    true
}

/// Verify that `path` is a location a privileged run may trust.
///
/// The path itself must be owned by SYSTEM or Administrators and grant no
/// write access to anyone else (see `win32::verify_private_path`). A path
/// that does not exist yet is checked through its nearest existing parent:
/// a source that is not on disk must still live somewhere a standard user
/// cannot create it, or it could be planted before its first use.
///
/// # Errors
/// Returns a message naming `kind` and `path` when the location is not
/// protected; the caller must fail closed instead of trusting the source.
fn verify_trusted_source(kind: &str, path: &Path) -> Result<(), String> {
    if !trusted_source_checks_enforced() {
        return Ok(());
    }

    let mut probe = path;
    loop {
        match aegis_common::win32::verify_private_path(probe) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let Some(parent) = probe.parent() else {
                    break;
                };
                if parent == probe {
                    break;
                }
                probe = parent;
            }
            Err(error) => {
                return Err(format!(
                    "refusing to use {kind} {}: {error}; privileged runs only read it from a protected location (owned by SYSTEM or Administrators, without write access for other principals)",
                    path.display()
                ));
            }
        }
    }
    Err(format!(
        "refusing to use {kind} {}: it does not exist and no parent directory is protected; create it in Aegis's protected data directory first",
        path.display()
    ))
}

/// Verify that a privileged scan's detection data lives in protected locations.
///
/// The signature database and the YARA rules decide which files are
/// classified as malicious and therefore quarantined; a user-writable source
/// would hand that decision to whoever can write the file. Called before the
/// engine is built, so an untrusted source aborts the scan instead of
/// quietly supplying rules. Both sources are checked so one run reports
/// every untrusted location.
///
/// # Errors
/// Returns an error naming each untrusted source; the scan fails closed.
fn verify_detection_sources(config: &Config) -> Result<(), String> {
    let mut problems = Vec::new();
    if let Err(error) = verify_trusted_source("signature database", &config.signature_db_path()) {
        problems.push(error);
    }
    if let Some(rules) = config.yara_rules_path() {
        if let Err(error) = verify_trusted_source("YARA rules directory", &rules) {
            problems.push(error);
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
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

    fn scan_args(cli: Cli) -> ScanArgs {
        match cli.command {
            Command::Scan(args) => args,
            other => panic!("expected scan command, got {other:?}"),
        }
    }

    #[test]
    fn parses_scan_with_path_as_custom_mode() {
        let args = scan_args(Cli::try_parse_from(["aegis", "scan", "samples"]).expect("scan"));
        assert_eq!(args.paths, vec![PathBuf::from("samples")]);
        assert!(!args.quick);
        assert!(!args.full);
    }

    #[test]
    fn parses_repeated_path_flags() {
        let args = scan_args(
            Cli::try_parse_from(["aegis", "scan", "--path", "one", "--path", "two"]).expect("scan"),
        );
        assert_eq!(args.path, vec![PathBuf::from("one"), PathBuf::from("two")]);
        assert!(args.paths.is_empty());
    }

    #[test]
    fn parses_quick_and_full_modes() {
        let quick = scan_args(Cli::try_parse_from(["aegis", "scan", "--quick"]).expect("quick"));
        assert!(quick.quick);
        let full = scan_args(Cli::try_parse_from(["aegis", "scan", "--full"]).expect("full"));
        assert!(full.full);
        assert!(!full.resume);
        let resume = scan_args(
            Cli::try_parse_from(["aegis", "scan", "--full", "--resume"]).expect("resume"),
        );
        assert!(resume.resume);
    }

    #[test]
    fn parses_scan_options() {
        let args = scan_args(
            Cli::try_parse_from([
                "aegis",
                "scan",
                "samples",
                "--exclude",
                "**\\node_modules\\**",
                "--exclude",
                "*.tmp",
                "--quarantine",
                "--report",
                "report.json",
            ])
            .expect("scan with options"),
        );
        assert_eq!(args.exclude.len(), 2);
        assert!(args.quarantine);
        assert_eq!(args.report, Some(PathBuf::from("report.json")));
    }

    #[test]
    fn rejects_scan_without_path_or_mode() {
        let error = Cli::try_parse_from(["aegis", "scan"]).expect_err("scan needs a mode");
        assert_eq!(error.kind(), ClapErrorKind::MissingRequiredArgument);
        assert_eq!(error.exit_code(), i32::from(CliExitCode::Usage.code()));
    }

    #[test]
    fn rejects_conflicting_scan_modes() {
        for argv in [
            vec!["aegis", "scan", "--quick", "--full"],
            vec!["aegis", "scan", "--quick", "samples"],
            vec!["aegis", "scan", "--full", "--path", "samples"],
        ] {
            let error = Cli::try_parse_from(argv).expect_err("conflicting modes must be rejected");
            assert_eq!(error.exit_code(), i32::from(CliExitCode::Usage.code()));
        }
    }

    #[test]
    fn rejects_resume_without_full() {
        let error = Cli::try_parse_from(["aegis", "scan", "samples", "--resume"])
            .expect_err("resume requires --full");
        assert_eq!(error.exit_code(), i32::from(CliExitCode::Usage.code()));
    }

    #[test]
    fn rejects_no_exclusions_with_exclude() {
        let error = Cli::try_parse_from([
            "aegis",
            "scan",
            "samples",
            "--no-exclusions",
            "--exclude",
            "*.tmp",
        ])
        .expect_err("contradictory exclusion flags");
        assert_eq!(error.exit_code(), i32::from(CliExitCode::Usage.code()));
    }

    #[test]
    fn parses_quarantine_subcommands() {
        assert!(matches!(
            Cli::try_parse_from(["aegis", "quarantine", "list"])
                .expect("list")
                .command,
            Command::Quarantine {
                command: QuarantineCommand::List
            }
        ));
        let cli = Cli::try_parse_from([
            "aegis",
            "quarantine",
            "restore",
            "abc",
            "--to",
            "dest",
            "--yes",
        ])
        .expect("restore");
        match cli.command {
            Command::Quarantine {
                command: QuarantineCommand::Restore { id, to, yes },
            } => {
                assert_eq!(id, "abc");
                assert_eq!(to, Some(PathBuf::from("dest")));
                assert!(yes);
            }
            other => panic!("expected restore, got {other:?}"),
        }
    }

    #[test]
    fn parses_audit_verify() {
        assert!(matches!(
            Cli::try_parse_from(["aegis", "audit", "verify"])
                .expect("audit verify")
                .command,
            Command::Audit {
                command: AuditCommand::Verify
            }
        ));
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
        assert_eq!(
            run(cli.command, &Config::default(), false),
            CliExitCode::Success
        );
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

    fn run_with(files: Vec<FileReport>) -> ScanRun {
        ScanRun {
            entries: files.into_iter().map(ScannedEntry::from_report).collect(),
            ..ScanRun::default()
        }
    }

    #[test]
    fn exit_code_priority_is_failure_then_malicious_then_incomplete_then_success() {
        let clean = run_with(vec![report_file(ScanStatus::Complete, Verdict::Clean)]);
        assert_eq!(clean.exit_code(), CliExitCode::Success);

        let suspicious = run_with(vec![report_file(ScanStatus::Complete, Verdict::Suspicious)]);
        assert_eq!(suspicious.exit_code(), CliExitCode::Success);

        let empty = run_with(Vec::new());
        assert_eq!(empty.exit_code(), CliExitCode::Success);

        let skipped = run_with(vec![report_file(ScanStatus::Skipped, Verdict::Unknown)]);
        assert_eq!(skipped.exit_code(), CliExitCode::Incomplete);

        let partial = run_with(vec![report_file(ScanStatus::Partial, Verdict::Unknown)]);
        assert_eq!(partial.exit_code(), CliExitCode::Incomplete);

        let malicious = run_with(vec![report_file(ScanStatus::Complete, Verdict::Malicious)]);
        assert_eq!(malicious.exit_code(), CliExitCode::ThreatDetected);

        let malicious_and_incomplete = run_with(vec![
            report_file(ScanStatus::Skipped, Verdict::Unknown),
            report_file(ScanStatus::Complete, Verdict::Malicious),
        ]);
        assert_eq!(
            malicious_and_incomplete.exit_code(),
            CliExitCode::ThreatDetected,
            "a malicious detection must win over an incomplete scan"
        );

        let failed = ScanRun {
            quarantine_failed: true,
            ..run_with(vec![report_file(ScanStatus::Complete, Verdict::Malicious)])
        };
        assert_eq!(failed.exit_code(), CliExitCode::Error);

        let root_failed = ScanRun {
            root_failed: true,
            ..run_with(Vec::new())
        };
        assert_eq!(root_failed.exit_code(), CliExitCode::Error);
    }

    #[test]
    fn rendered_report_contains_status_verdict_and_summary() {
        let mut malicious = report_file(ScanStatus::Complete, Verdict::Malicious);
        malicious.detections = vec![aegis_common::Detection {
            rule_id: "test:rule".to_owned(),
            name: "Test.Rule".to_owned(),
            severity: Severity::High,
            confidence: aegis_common::Confidence::new(80),
            source: DetectionSource::Yara,
            description: "mock detection".to_owned(),
        }];
        let skipped = report_file(ScanStatus::Skipped, Verdict::Unknown);
        let rendered = render_run(&run_with(vec![malicious, skipped]));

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
    fn rendered_report_marks_excluded_and_cached_entries() {
        let mut run = run_with(vec![report_file(ScanStatus::Complete, Verdict::Clean)]);
        run.entries.push(ScannedEntry {
            path: PathBuf::from("ignored.bin"),
            outcome: EntryOutcome::Excluded,
            report: None,
            exclusion: Some("**\\ignored.bin".to_owned()),
        });
        run.exclusion_hits.insert("**\\ignored.bin".to_owned(), 1);
        if let Some(entry) = run.entries.first_mut() {
            entry.outcome = EntryOutcome::Cached;
        }

        let rendered = render_run(&run);
        assert!(
            rendered.contains("ignored.bin: excluded (pattern: **\\ignored.bin)"),
            "{rendered}"
        );
        assert!(rendered.contains("cache: reused"), "{rendered}");
        assert!(rendered.contains("1 excluded, 1 cached"), "{rendered}");
    }

    #[test]
    fn json_report_serializes_excluded_and_scanned_entries() {
        let mut run = run_with(vec![report_file(ScanStatus::Complete, Verdict::Clean)]);
        run.mode = "custom".to_owned();
        run.entries.push(ScannedEntry {
            path: PathBuf::from("ignored.bin"),
            outcome: EntryOutcome::Excluded,
            report: None,
            exclusion: Some("*.bin".to_owned()),
        });
        let json = report_json(&run);
        assert_eq!(json["mode"], "custom");
        assert_eq!(json["files"][0]["status"], "complete");
        assert_eq!(json["files"][0]["verdict"], "clean");
        assert_eq!(json["files"][1]["status"], "excluded");
        assert_eq!(json["files"][1]["exclusion"], "*.bin");
        assert_eq!(json["summary"]["files"], 2);
        assert_eq!(json["summary"]["excluded"], 1);
    }

    #[test]
    fn run_scan_of_a_missing_path_is_an_error() {
        // Give the engine a real database and manifest, and keep the data
        // directory in the temp dir, so the only possible failure left is the
        // missing scan path itself.
        let dir = tempfile::tempdir().expect("temporary directory");
        let database = dir.path().join("signatures.db");
        let manifest = aegis_detection::bootstrap::sidecar_manifest_path(&database);
        aegis_signatures::SignatureDatabaseBuilder::new("test-1", "tests")
            .build_with_manifest(&database, &manifest)
            .expect("build signature database");
        let config = Config {
            data_dir: dir.path().join("data"),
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
        assert_eq!(run(cli.command, &config, false), CliExitCode::Error);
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
            source: DetectionSource::Yara,
            description: "desc\0with nul".to_owned(),
        }];

        let rendered = render_run(&run_with(vec![file]));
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
        assert_eq!(
            run(cli.command, &Config::default(), false),
            CliExitCode::Success
        );
    }

    #[test]
    fn load_config_reads_an_explicit_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("custom.json");
        std::fs::write(&path, r#"{"log_level": "debug"}"#).expect("write configuration");

        let config = load_config(Some(&path), false).expect("explicit configuration should load");
        assert_eq!(config.log_level, aegis_common::LogLevel::Debug);
    }

    #[test]
    fn load_config_rejects_a_missing_explicit_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("missing.json");

        let error = load_config(Some(&path), false)
            .expect_err("a missing explicit configuration is an error");
        assert!(error.contains("missing.json"), "unexpected error: {error}");
    }

    #[test]
    fn load_config_rejects_a_missing_explicit_default_named_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join(Config::DEFAULT_FILE_NAME);

        let error = load_config(Some(&path), false)
            .expect_err("a missing explicit aegis.json is still an error");
        assert!(error.contains("aegis.json"), "unexpected error: {error}");
    }

    #[test]
    fn load_config_rejects_a_malformed_explicit_file() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("broken.json");
        std::fs::write(&path, "{ not json").expect("write configuration");

        let error =
            load_config(Some(&path), false).expect_err("a malformed configuration is an error");
        assert!(error.contains("broken.json"), "unexpected error: {error}");
    }

    #[test]
    fn privileged_runs_refuse_to_adopt_a_configuration_from_the_current_directory() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let cwd_config = dir.path().join(Config::DEFAULT_FILE_NAME);
        std::fs::write(&cwd_config, r#"{"log_level": "warn"}"#).expect("write configuration");

        let error = resolve_config(None, &cwd_config, true)
            .expect_err("a privileged run must not adopt the current directory's configuration");
        assert!(
            error.contains("refusing to auto-load"),
            "unexpected error: {error}"
        );
        assert!(
            error.contains("--config"),
            "the error must say how to proceed: {error}"
        );
        assert!(
            error.contains(Config::DEFAULT_FILE_NAME),
            "the error must name the refused file: {error}"
        );
    }

    #[test]
    fn ordinary_runs_still_auto_load_a_configuration_from_the_current_directory() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let cwd_config = dir.path().join(Config::DEFAULT_FILE_NAME);
        std::fs::write(&cwd_config, r#"{"log_level": "warn"}"#).expect("write configuration");

        let config = resolve_config(None, &cwd_config, false)
            .expect("an ordinary run adopts a readable aegis.json");
        assert_eq!(config.log_level, aegis_common::LogLevel::Warn);
    }

    #[test]
    fn privileged_runs_refuse_a_configuration_file_in_a_user_writable_location() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("custom.json");
        std::fs::write(&path, r#"{"log_level": "debug"}"#).expect("write configuration");

        let error = load_config(Some(&path), true)
            .expect_err("a user-writable configuration must not feed a privileged run");
        assert!(
            error.contains("configuration file"),
            "unexpected error: {error}"
        );

        // The same file stays usable for an ordinary run.
        load_config(Some(&path), false).expect("an ordinary run may read its own configuration");
    }

    #[test]
    fn privileged_runs_refuse_a_signature_database_in_a_user_writable_location() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let config = Config {
            signature_db: Some(dir.path().join("signatures.db")),
            ..Config::default()
        };

        let error = verify_detection_sources(&config)
            .expect_err("a user-writable signature database must not feed a privileged scan");
        assert!(
            error.contains("signature database"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn privileged_runs_refuse_yara_rules_in_a_user_writable_location() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let config = Config {
            yara_rules_dir: Some(dir.path().join("rules")),
            ..Config::default()
        };

        let error = verify_detection_sources(&config)
            .expect_err("user-writable YARA rules must not feed a privileged scan");
        assert!(
            error.contains("YARA rules directory"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn privileged_runs_refuse_missing_detection_sources_below_a_writable_parent() {
        // Nothing exists yet below the temp directory: the nearest existing
        // parent is user-writable, so a standard user could plant the source
        // before the first use and the scan must fail closed.
        let dir = tempfile::tempdir().expect("temporary directory");
        let config = Config {
            data_dir: dir.path().join("fresh-data"),
            ..Config::default()
        };

        let error = verify_detection_sources(&config)
            .expect_err("a source below a writable parent must not feed a privileged scan");
        assert!(
            error.contains("signature database"),
            "unexpected error: {error}"
        );
    }

    #[ignore = "requires administrator rights to set a private DACL; CI runs ignored tests"]
    #[test]
    fn privileged_runs_accept_detection_sources_in_a_protected_location() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let database = dir.path().join("signatures.db");
        std::fs::write(&database, b"placeholder").expect("write the database file");
        aegis_common::win32::apply_private_dacl(&database, None).expect("make the file private");

        let config = Config {
            signature_db: Some(database),
            ..Config::default()
        };
        verify_detection_sources(&config).expect("a protected signature database is accepted");
    }

    #[test]
    fn content_inputs_hash_tracks_nested_rule_changes() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let rules = dir.path().join("rules");
        let nested = rules.join("nested");
        std::fs::create_dir_all(&nested).expect("rules directory");
        let rule = nested.join("rule.yar");
        std::fs::write(&rule, b"rule one { condition: true }").expect("rule file");
        let config = Config {
            yara_rules_dir: Some(rules),
            ..Config::default()
        };

        let before = content_inputs_hash(&config);
        assert_eq!(
            before,
            content_inputs_hash(&config),
            "the hash must be deterministic"
        );

        std::fs::write(&rule, b"rule one { condition: false }").expect("rule file");
        let changed = content_inputs_hash(&config);
        assert_ne!(
            before, changed,
            "changed rule contents must invalidate the cache"
        );

        std::fs::write(nested.join("added.yara"), b"rule two { condition: true }")
            .expect("rule file");
        assert_ne!(
            changed,
            content_inputs_hash(&config),
            "a new rule in a subdirectory must invalidate the cache"
        );
    }

    #[test]
    fn stronger_verdict_never_downgrades() {
        assert_eq!(
            stronger_verdict(Verdict::Clean, Verdict::Suspicious),
            Verdict::Suspicious
        );
        assert_eq!(
            stronger_verdict(Verdict::Unknown, Verdict::Clean),
            Verdict::Unknown
        );
        assert_eq!(
            stronger_verdict(Verdict::Suspicious, Verdict::Malicious),
            Verdict::Malicious
        );
        assert_eq!(
            stronger_verdict(Verdict::Malicious, Verdict::Unknown),
            Verdict::Malicious
        );
    }

    #[test]
    fn empty_digest_recheck_keeps_the_previous_verdict() {
        // No new detections: the digest-only re-check is Unknown, so the old
        // verdict must be kept rather than cached as Unknown.
        assert_eq!(
            refreshed_verdict(Verdict::Clean, Verdict::Unknown, 0),
            Verdict::Clean
        );
        assert_eq!(
            refreshed_verdict(Verdict::Malicious, Verdict::Unknown, 0),
            Verdict::Malicious
        );
        // A new detection always wins.
        assert_eq!(
            refreshed_verdict(Verdict::Clean, Verdict::Malicious, 1),
            Verdict::Malicious
        );
    }

    /// A digest re-check that fails structurally must not answer from the
    /// cache: the stale clean entry is invalidated and the file is rescanned,
    /// so a signature database update can never be laundered into "checked,
    /// clean" by a detector that did not actually run.
    #[cfg(windows)]
    #[test]
    fn failed_digest_recheck_never_refreshes_a_clean_entry() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, b"ordinary bytes").expect("sample file");

        let fingerprint = fingerprint_of(&file).expect("file fingerprint");
        let cache_path = dir.path().join("state.db");
        let mut cache = Some(ScanCache::open(&cache_path, 30).expect("scan cache"));
        let stale = CachedEntry {
            sha256: aegis_common::Sha256Digest::from_bytes([7u8; 32]),
            verdict: Verdict::Clean,
            detections: Vec::new(),
            signature_db_version: "old-signatures".to_owned(),
            content_inputs_hash: "same-engine-inputs".to_owned(),
            scanned_at: unix_now(),
        };
        cache
            .as_mut()
            .expect("cache")
            .store_with_fingerprint(&file, &fingerprint, &stale)
            .expect("plant the stale clean entry");

        // The hash re-check fails at scan time (database locked or replaced
        // mid-scan, malformed row): the digest detector errors on every input.
        struct FailingDigestDetector;
        impl aegis_detection::Detector for FailingDigestDetector {
            fn name(&self) -> &'static str {
                "failing-hash"
            }
            fn requires_data(&self) -> bool {
                false
            }
            fn detect(
                &self,
                _input: &aegis_detection::ScanInput<'_>,
            ) -> Result<Vec<aegis_common::Detection>, aegis_detection::DetectionError> {
                Err(aegis_detection::DetectionError::Detector(
                    "simulated signature database failure".to_owned(),
                ))
            }
        }
        let mut engine = aegis_detection::DetectionEngine::new();
        engine.register(Box::new(FailingDigestDetector));
        let exclusions = ExclusionSet::compile(&[]).expect("no exclusions");
        let config = Config::default();
        let inputs = ScanInputs {
            config: &config,
            exclusions: &exclusions,
            engine: &engine,
            signature_version: "new-signatures".to_owned(),
            content_inputs_hash: "same-engine-inputs".to_owned(),
        };
        let mut run = ScanRun::default();

        scan_file_entry(&file, &inputs, &mut cache, &mut run);

        // The failure must surface as a real scan result, not a cache hit.
        assert_eq!(run.entries.len(), 1, "exactly one entry");
        let entry = &run.entries[0];
        assert_ne!(
            entry.outcome,
            EntryOutcome::Cached,
            "a failed digest re-check must not be answered from the cache"
        );
        let report = entry.report.as_ref().expect("a report");
        assert!(
            !(report.status == ScanStatus::Complete && report.verdict == Verdict::Clean),
            "a failed re-check must never produce a complete clean report: {report:?}"
        );
        assert!(
            !report.errors.is_empty(),
            "the detector failure must be visible: {report:?}"
        );

        // The stale entry must not survive under the new database version.
        let surviving = cache
            .as_ref()
            .expect("cache")
            .lookup(&file, &fingerprint)
            .expect("cache lookup");
        assert!(
            surviving.is_none(),
            "the stale clean entry must be invalidated, found {surviving:?}"
        );
    }

    #[test]
    fn internal_path_check_is_component_aware() {
        let data_dir = if cfg!(windows) {
            PathBuf::from(r"C:\ProgramData\Aegis")
        } else {
            PathBuf::from("/var/lib/aegis")
        };
        let config = Config {
            data_dir: data_dir.clone(),
            ..Config::default()
        };

        let inside = data_dir.join("quarantine").join("object.bin");
        assert!(is_internal_path(&config, &inside));

        let sibling = if cfg!(windows) {
            PathBuf::from(r"C:\ProgramData\Aegis-Other\file.txt")
        } else {
            PathBuf::from("/var/lib/aegis-other/file.txt")
        };
        assert!(
            !is_internal_path(&config, &sibling),
            "a shared name prefix is not containment"
        );

        #[cfg(windows)]
        {
            let different_case = PathBuf::from(r"c:\programdata\AEGIS\Quarantine\object.bin");
            assert!(
                is_internal_path(&config, &different_case),
                "Windows paths compare case-insensitively"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn dedup_roots_drops_nested_targets() {
        let deduped = dedup_roots(vec![
            PathBuf::from(r"C:\Data"),
            PathBuf::from(r"C:\Data\Sub"),
            PathBuf::from(r"c:\data"),
            PathBuf::from(r"C:\Other"),
        ]);
        assert_eq!(
            deduped,
            vec![PathBuf::from(r"C:\Data"), PathBuf::from(r"C:\Other")]
        );
    }

    #[test]
    fn path_comparison_strips_verbatim_prefixes_and_ignores_ascii_case() {
        assert!(same_windows_path(
            Path::new(r"C:\ProgramData\Aegis"),
            Path::new(r"\\?\C:\ProgramData\Aegis")
        ));
        assert!(same_windows_path(
            Path::new(r"c:\programdata\aegis\"),
            Path::new(r"\\?\C:\ProgramData\Aegis")
        ));
        assert!(same_windows_path(
            Path::new(r"\\server\share\Aegis"),
            Path::new(r"\\?\UNC\server\share\Aegis")
        ));
        assert!(!same_windows_path(
            Path::new(r"C:\ProgramData\Aegis"),
            Path::new(r"C:\ProgramData\Aegis-Other")
        ));
        assert!(!same_windows_path(
            Path::new(r"C:\Data"),
            Path::new(r"D:\Data")
        ));
        assert!(
            !same_windows_path(Path::new(r"C:\Data\Sub"), Path::new(r"C:\Data")),
            "a child is not the same path as its parent"
        );
    }

    /// Plant an arbitrary ACE on a path for a test (never used by production).
    #[cfg(windows)]
    fn plant_icacls(path: &Path, args: &[&str]) -> Result<(), String> {
        let icacls = aegis_common::win32::icacls_path().map_err(|error| error.to_string())?;
        let status = std::process::Command::new(icacls)
            .arg(path)
            .args(args)
            .status()
            .map_err(|error| error.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("icacls {args:?} failed"))
        }
    }
    /// Create an NTFS directory junction; available to standard users, unlike
    /// directory symlinks. Returns `false` when the platform refuses.
    #[cfg(windows)]
    fn create_junction(link: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    #[cfg(windows)]
    #[test]
    fn junction_redirected_directory_is_rejected() {
        let target = tempfile::tempdir().expect("target directory");
        let root = tempfile::tempdir().expect("temporary directory");
        let link = root.path().join("link");
        assert!(
            create_junction(&link, target.path()),
            "junction creation is required for this test"
        );

        let error = reject_redirected_path(&link).expect_err("a junction must be rejected");
        assert!(error.contains("link"), "unexpected error: {error}");
    }

    #[cfg(windows)]
    #[test]
    fn short_named_path_is_not_treated_as_a_redirect() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let long = dir.path().join("Aegis Long Directory Name");
        std::fs::create_dir_all(&long).expect("create long directory");
        let short = aegis_common::win32::short_path(&long).expect("short path query");
        if short
            .to_string_lossy()
            .eq_ignore_ascii_case(&long.to_string_lossy())
        {
            panic!(
                "8.3 short names are disabled on this volume; the short-name redirect check cannot be verified"
            );
        }

        reject_redirected_path(&short)
            .expect("an 8.3 short name is not a junction or reparse point");
    }

    #[cfg(windows)]
    #[test]
    fn junction_in_an_ancestor_is_rejected() {
        let target = tempfile::tempdir().expect("target directory");
        let root = tempfile::tempdir().expect("temporary directory");
        let link = root.path().join("link");
        assert!(
            create_junction(&link, target.path()),
            "junction creation is required for this test"
        );
        let nested = link.join("nested");
        std::fs::create_dir(&nested).expect("nested directory");

        let error = reject_redirected_path(&nested)
            .expect_err("a junction in an ancestor must be rejected");
        assert!(error.contains("link"), "unexpected error: {error}");
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "symlink creation may be denied on Windows; CI runs ignored tests"]
    fn symlink_in_an_ancestor_is_rejected() {
        let target = tempfile::tempdir().expect("target directory");
        let root = tempfile::tempdir().expect("temporary directory");
        let link = root.path().join("link");
        std::os::windows::fs::symlink_dir(target.path(), &link)
            .expect("this test requires symlink creation rights");
        let nested = link.join("nested");
        std::fs::create_dir(&nested).expect("nested directory");

        let error =
            reject_redirected_path(&nested).expect_err("a symlink in an ancestor must be rejected");
        assert!(error.contains("link"), "unexpected error: {error}");
    }

    #[cfg(windows)]
    #[test]
    fn junction_swapped_in_after_a_check_is_detected_on_recheck() {
        let target = tempfile::tempdir().expect("target directory");
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("data");
        std::fs::create_dir(&path).expect("data directory");
        reject_redirected_path(&path).expect("a real directory is accepted");

        // Swap the directory for a junction, as an attacker would between the
        // check and the next use.
        std::fs::remove_dir(&path).expect("remove directory");
        assert!(
            create_junction(&path, target.path()),
            "junction creation is required for this test"
        );

        let error =
            reject_redirected_path(&path).expect_err("the swapped junction must be detected");
        assert!(error.contains("data"), "unexpected error: {error}");
    }

    #[cfg(windows)]
    #[test]
    fn existing_reparse_child_fails_closed() {
        let target = tempfile::tempdir().expect("target directory");
        let root = tempfile::tempdir().expect("temporary directory");
        let link = root.path().join("planted");
        assert!(
            create_junction(&link, target.path()),
            "junction creation is required for this test"
        );

        let error = secure_existing_children(root.path())
            .expect_err("a pre-existing junction must fail closed");
        assert!(error.contains("planted"), "unexpected error: {error}");
        assert!(error.contains("reparse point"), "unexpected error: {error}");
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "the junction must be refused, never deleted or followed"
        );
    }

    #[cfg(windows)]
    #[test]
    fn existing_user_owned_child_is_refused() {
        // No administrator rights are needed: resetting the ACL of a file the
        // user owns succeeds, but the owner stays the user, so it is refused
        // instead of being silently accepted.
        let root = tempfile::tempdir().expect("temporary directory");
        let child = root.path().join("planted.bin");
        std::fs::write(&child, b"planted").expect("planted child");

        let error =
            secure_existing_children(root.path()).expect_err("a user-owned child must be refused");
        assert!(error.contains("planted.bin"), "unexpected error: {error}");
        assert!(
            error.contains("still not private"),
            "unexpected error: {error}"
        );
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "requires administrator rights; CI runs ignored tests"]
    fn provisioning_repairs_a_permissive_existing_child() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = temp.path().join("data");
        std::fs::create_dir_all(&root).expect("data directory");
        let child = root.join("planted.bin");
        std::fs::write(&child, b"planted").expect("planted child");

        // Administrator-owned but explicitly world-writable, like a child
        // planted before the first elevated run.
        plant_icacls(&child, &["/setowner", "*S-1-5-32-544"]).expect("set owner");
        plant_icacls(&child, &["/grant", "*S-1-1-0:(F)"]).expect("grant Everyone");
        aegis_common::win32::verify_private_path(&child)
            .expect_err("the planted child starts insecure");

        // Framed as the data-directory root (one argument change with the
        // original `temp.path()` root): provisioning a child under an
        // unprovisioned parent is now refused by the window-safety
        // precondition, and that refusal is covered by
        // `provisioning_fails_closed_when_the_parent_is_not_private`.
        ensure_private_directory(&root, &root).expect("provisioning repairs the planted child");

        aegis_common::win32::verify_private_path(&child)
            .expect("the child inherits the private parent DACL");
    }

    #[test]
    fn provisioning_outside_the_data_directory_is_refused() {
        let data = tempfile::tempdir().expect("data directory");
        let outside = tempfile::tempdir().expect("outside directory");
        let target = outside.path().join("planted");

        let error = ensure_private_directory(&target, data.path())
            .expect_err("a path outside the data directory must be refused");
        assert!(
            error.contains("outside Aegis's data directory"),
            "unexpected error: {error}"
        );
    }

    /// The refusal must happen *before* the directory is created: the old
    /// order created the whole tree first and only then refused, so a
    /// caller-supplied path outside the data directory still got a directory
    /// planted under it.
    #[test]
    fn refused_provisioning_creates_nothing() {
        let data = tempfile::tempdir().expect("data directory");
        let outside = tempfile::tempdir().expect("outside directory");
        let target = outside.path().join("planted").join("quarantine");

        let error = ensure_private_directory(&target, data.path())
            .expect_err("a path outside the data directory must be refused");
        assert!(
            error.contains("outside Aegis's data directory"),
            "unexpected error: {error}"
        );
        assert!(
            !target.exists(),
            "nothing may be created through a refused path, but {} exists",
            target.display()
        );
        assert!(
            !target.parent().expect("parent").exists(),
            "not even the parent may be created: {}",
            target.parent().expect("parent").display()
        );
    }

    /// A junction planted as an ancestor must be rejected before
    /// `create_dir_all` follows it: otherwise provisioning creates the
    /// directory tree *through* the junction, in a location the attacker
    /// chose, before any check runs.
    #[test]
    #[cfg(windows)]
    fn provisioning_never_creates_through_a_junction() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let data = temp.path().join("data");
        std::fs::create_dir_all(&data).expect("data directory");
        let victim = temp.path().join("victim");
        std::fs::create_dir_all(&victim).expect("victim directory");
        let link = data.join("quarantine");
        assert!(
            create_junction(&link, &victim),
            "junction creation is required for this test"
        );
        let target = link.join("objects");

        let error = ensure_private_directory(&target, &data)
            .expect_err("a redirected path must be refused");
        assert!(
            error.contains("refusing to use"),
            "unexpected error: {error}"
        );
        assert!(
            !victim.join("objects").exists(),
            "provisioning must not create {} through the junction",
            victim.join("objects").display()
        );
    }

    /// Every provisioning entry point must reach the data directory root
    /// first: a user-owned root could rename or swap the very children the
    /// command is about to trust. The junction makes the root itself
    /// refuseable without administrator rights — the refusal names whichever
    /// path was checked first, so the root must come before any child.
    #[cfg(windows)]
    fn data_root_is_checked_first(entry: impl Fn(&Config) -> Result<(), String>) -> String {
        let target = tempfile::tempdir().expect("target directory");
        let temp = tempfile::tempdir().expect("temporary directory");
        let data = temp.path().join("data");
        assert!(
            create_junction(&data, target.path()),
            "junction creation is required for this test"
        );
        let config = Config {
            data_dir: data.clone(),
            ..Config::default()
        };

        let error = entry(&config).expect_err("a redirected data directory root must be refused");
        assert!(
            error.contains(&format!("refusing to use {}:", data.display())),
            "the data directory root must be checked before any child: {error}"
        );
        error
    }

    #[cfg(windows)]
    #[test]
    fn quarantine_provisioning_starts_at_the_data_directory_root() {
        let error = data_root_is_checked_first(prepare_quarantine_directory);
        assert!(
            !error.contains("quarantine"),
            "the refusal must name the root, not the quarantine child: {error}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn audit_opening_starts_at_the_data_directory_root() {
        let error = data_root_is_checked_first(|config| open_audit(config).map(|_| ()));
        assert!(
            !error.contains("keys") && !error.contains("audit"),
            "the refusal must name the root, not a child directory: {error}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn audit_verify_starts_at_the_data_directory_root() {
        let error = data_root_is_checked_first(run_audit_verify);
        assert!(
            !error.contains("keys") && !error.contains("audit"),
            "the refusal must name the root, not a child directory: {error}"
        );
    }

    /// The test-only bypass must be unreachable in a release build.
    ///
    /// This test is compiled only by `cargo test --release`
    /// (`#[cfg(not(debug_assertions))]`): with the variable set to its
    /// active value, a release build must still report the bypass inactive
    /// and keep the privileged-source gate enforced, so a shipped binary
    /// can never skip the private-directory verification or the trusted
    /// source checks. The debug half of the contract is pinned by the
    /// integration tests (`tests/cli.rs`, `tests/m2.rs`), which set the
    /// same variable and depend on it being honored.
    #[test]
    #[cfg(not(debug_assertions))]
    fn insecure_bypass_is_unreachable_in_release_builds() {
        std::env::set_var(TEST_ALLOW_INSECURE_QUARANTINE_ENV, "1");
        assert!(
            !insecure_private_directory_allowed(),
            "the insecure-directory bypass must stay inactive in a release build"
        );
        assert!(
            trusted_source_checks_enforced(),
            "privileged source verification must stay enforced in a release build"
        );
        std::env::remove_var(TEST_ALLOW_INSECURE_QUARANTINE_ENV);
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "requires administrator rights; CI runs ignored tests"]
    fn scan_cache_refuses_a_user_owned_database() {
        assert!(
            !insecure_private_directory_allowed(),
            "this test must run without the insecure-directory bypass"
        );
        let temp = tempfile::tempdir().expect("temporary directory");
        let config = Config {
            data_dir: temp.path().join("data"),
            ..Config::default()
        };
        ensure_private_directory(&config.data_dir, &config.data_dir)
            .expect("provision the data directory root");
        let state = config
            .state_db_path()
            .parent()
            .expect("the state database has a parent")
            .to_path_buf();
        ensure_private_directory(&state, &config.data_dir).expect("provision the state directory");

        // A well-formed database planted inside the private state
        // directory: its forged "clean" rows would whitelist files the
        // signature database has since learned to catch.
        let database = config.state_db_path();
        std::fs::write(&database, b"").expect("plant the database");
        // Owned by the Users group rather than whichever account runs the
        // test, so the rejection does not depend on the runner's identity.
        plant_icacls(&database, &["/setowner", "*S-1-5-32-545"]).expect("plant the owner");
        assert!(
            open_scan_cache(&config).is_none(),
            "a user-owned cache database must not be trusted"
        );

        // The same file, once it carries a private owner and DACL, is used.
        aegis_common::win32::apply_private_dacl(&database, None)
            .expect("private DACL for the database");
        assert!(
            open_scan_cache(&config).is_some(),
            "a private cache database must be used"
        );
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "requires administrator rights; CI runs ignored tests"]
    fn audit_verify_refuses_a_user_owned_audit_directory() {
        assert!(
            !insecure_private_directory_allowed(),
            "this test must run without the insecure-directory bypass"
        );
        let temp = tempfile::tempdir().expect("temporary directory");
        let config = Config {
            data_dir: temp.path().join("data"),
            ..Config::default()
        };
        ensure_private_directory(&config.data_dir, &config.data_dir)
            .expect("provision the data directory root");
        // Created *after* provisioning, so it inherits the private DACL
        // like a standard user's plant would ...
        std::fs::create_dir_all(config.audit_dir()).expect("create the audit directory");
        // ... but the owner does not follow from creation here: the test
        // runs elevated, and Windows stamps a new object with the token's
        // default owner, which for a member of the Administrators group is
        // the *group*, not the user (CI run 52434913153: without this
        // plant the directory verified as private and the refusal never
        // fired). Plant the foreign owner explicitly — the same way
        // `scan_cache_refuses_a_user_owned_database` does — and assert the
        // premise so it cannot drift silently again.
        plant_icacls(&config.audit_dir(), &["/setowner", "*S-1-5-32-545"])
            .expect("plant the user owner");
        aegis_common::win32::verify_private_path(&config.audit_dir())
            .expect_err("the planted audit directory must start out user-owned");

        let error =
            run_audit_verify(&config).expect_err("a user-owned audit directory must be refused");
        assert!(
            error.contains("still not private"),
            "unexpected error: {error}"
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires administrator rights; CI runs ignored tests"]
    fn provisioning_clears_explicit_and_inherited_aces() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let parent = temp.path().join("parent");
        let root = parent.join("data");
        std::fs::create_dir_all(&root).expect("data directory");

        // An inherited permissive ACE from the parent ...
        plant_icacls(&parent, &["/grant", "*S-1-1-0:(OI)(CI)F"]).expect("grant inherited");
        // ... plus an explicit permissive ACE on the child itself.
        plant_icacls(&root, &["/grant", "*S-1-1-0:(F)"]).expect("grant explicit");
        aegis_common::win32::verify_private_path(&root).expect_err("starts insecure");

        // Framed as the data-directory root (one argument change with the
        // original `temp.path()` root): the permissive parent premise now
        // belongs to
        // `provisioning_fails_closed_when_the_parent_is_not_private`, while
        // clearing both the inherited and the explicit permissive ACEs stays
        // asserted here.
        ensure_private_directory(&root, &root).expect("provisioning must end private");

        aegis_common::win32::verify_private_path(&root).expect("private after provisioning");
    }

    /// The window-safety precondition of `apply_private_dacl` is enforced,
    /// not just documented: a child may only be provisioned below an
    /// already-private parent, so the ACEs it inherits between `icacls`
    /// steps can never be wider than the final state. A permissive parent
    /// makes provisioning fail closed — the sequence never runs and the
    /// child is never private. No elevation is needed: the refusal happens
    /// before any `icacls` invocation.
    #[cfg(windows)]
    #[test]
    fn provisioning_fails_closed_when_the_parent_is_not_private() {
        assert!(
            !insecure_private_directory_allowed(),
            "this test must run without the insecure-directory bypass"
        );
        let temp = tempfile::tempdir().expect("temporary directory");
        let data = temp.path().join("data");
        std::fs::create_dir_all(&data).expect("data directory");
        // The parent is writable by everyone: exactly the state the
        // precondition refuses to provision any child under.
        plant_icacls(&data, &["/grant", "*S-1-1-0:(OI)(CI)F"])
            .expect("grant Everyone on the parent");

        let child = data.join("audit");
        let error = ensure_private_directory(&child, &data)
            .expect_err("a child of a permissive parent must be refused");
        assert!(
            error.contains("is not private")
                && error.contains("the parent must be provisioned first"),
            "unexpected error: {error}"
        );

        // Fail closed: the `icacls` sequence never ran, so the child was
        // never made private and can never be trusted — it still carries
        // the parent's permissive inherited ACE and its creating owner.
        aegis_common::win32::verify_private_path(&child)
            .expect_err("the refused child must not be private");
    }
}
