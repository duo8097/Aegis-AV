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
/// private-directory verification. It exists because a test temp directory is
/// owned by the test user and therefore can never pass the SYSTEM/
/// Administrators check. Release builds ignore it entirely.
const TEST_ALLOW_INSECURE_QUARANTINE_ENV: &str = "AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR";

/// File name of the DPAPI-protected quarantine master key inside `key_dir`.
const QUARANTINE_KEY_FILE: &str = "quarantine.key";

/// File name of the DPAPI-protected audit MAC key inside `key_dir`.
const AUDIT_KEY_FILE: &str = "audit.key";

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
        Command::Scan(args) => scan(&args, config),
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
fn scan(args: &ScanArgs, config: &Config) -> CliExitCode {
    match run_scan(args, config) {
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
fn run_scan(args: &ScanArgs, config: &Config) -> Result<ScanRun, String> {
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
            dedup_paths(targets.into_iter().map(|target| target.path).collect()),
        ));
    }
    if args.full {
        let targets = full_targets(config)
            .map_err(|error| format!("failed to resolve full-scan targets: {error}"))?;
        return Ok((
            "full",
            dedup_paths(targets.into_iter().map(|target| target.path).collect()),
        ));
    }

    let mut roots = args.paths.clone();
    roots.extend(args.path.iter().cloned());
    Ok(("custom", dedup_paths(roots)))
}

/// Drop exact duplicates while preserving order.
fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    paths
        .into_iter()
        .filter(|path| seen.insert(path.clone()))
        .collect()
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
/// never turn a scan into a failure or a false clean.
fn open_scan_cache(config: &Config) -> Option<ScanCache> {
    let path = config.state_db_path();
    if let Some(parent) = path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            eprintln!(
                "warning: cannot create the scan-cache directory {}: {error}",
                parent.display()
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

/// Hash of the non-database engine inputs (engine version, YARA rule files).
fn content_inputs_hash(config: &Config) -> String {
    let mut material = format!("aegis-cli/{}", env!("CARGO_PKG_VERSION"));
    if let Some(rules) = config.yara_rules_path() {
        let _ = write!(material, "|yara:{}", rules.display());
        if let Ok(entries) = std::fs::read_dir(&rules) {
            let mut listing: Vec<String> = entries
                .flatten()
                .map(|entry| {
                    let path = entry.path();
                    let size = entry.metadata().map_or(0, |metadata| metadata.len());
                    format!("{}:{size}", path.display())
                })
                .collect();
            listing.sort();
            for item in listing {
                let _ = write!(material, "|{item}");
            }
        }
    }
    aegis_scanner::hash_bytes(material.as_bytes()).to_hex()
}

/// Whether `path` is inside Aegis's own data directory (always excluded).
fn is_internal_path(config: &Config, path: &Path) -> bool {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    absolute.starts_with(&config.data_dir)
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
        .find(|(directory, _)| path.starts_with(directory))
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
            if outcome.verdict == Verdict::Malicious {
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
            }
            if entry.verdict == Verdict::Malicious {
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
                let mut detections: Vec<_> = entry
                    .detections
                    .iter()
                    .filter(|detection| detection.source != DetectionSource::Hash)
                    .cloned()
                    .collect();
                detections.extend(outcome.detections);
                let refreshed = CachedEntry {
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
    if !yes && !confirm(&format!("Restore quarantine item {id}? [y/N] "))? {
        return Err("restore aborted: no confirmation".to_owned());
    }
    if let Some(destination) = to {
        if !destination.is_dir() {
            return Err(format!(
                "--to {} is not an existing directory",
                destination.display()
            ));
        }
    }

    let mut store = open_store(config)?;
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
    std::fs::create_dir_all(config.key_dir()).map_err(|error| {
        format!(
            "failed to create the key directory {}: {error}",
            config.key_dir().display()
        )
    })?;
    let key = QuarantineStore::load_or_create_master_key(&quarantine_key_path(config))
        .map_err(|error| format!("failed to load the quarantine key: {error}"))?;
    QuarantineStore::open(&config.quarantine_dir(), &config.state_db_path(), key)
        .map_err(|error| format!("failed to open the quarantine store: {error}"))
}

/// Open the audit log with the DPAPI-protected key from `key_dir`.
fn open_audit(config: &Config) -> Result<AuditLog, String> {
    std::fs::create_dir_all(config.key_dir()).map_err(|error| {
        format!(
            "failed to create the key directory {}: {error}",
            config.key_dir().display()
        )
    })?;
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

/// Create, probe and verify the quarantine directory.
fn prepare_quarantine_directory(config: &Config) -> Result<(), String> {
    let dir = config.quarantine_dir();
    std::fs::create_dir_all(&dir).map_err(|error| quarantine_dir_error(&error, &dir))?;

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
        Err(error) => return Err(quarantine_dir_error(&error, &dir)),
    }

    if insecure_quarantine_dir_allowed() {
        // Loud on purpose: this disables a security control and must never be
        // used outside the test suite.
        eprintln!(
            "WARNING: quarantine directory ACL verification is DISABLED by {TEST_ALLOW_INSECURE_QUARANTINE_ENV} (debug build only). Never use this outside tests."
        );
        return Ok(());
    }

    match aegis_common::win32::verify_private_directory(&dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Err(format!(
            "quarantine requires administrator privileges: the quarantine directory {} is not private ({error})",
            dir.display()
        )),
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            eprintln!(
                "warning: quarantine directory ACL verification is not supported on this platform"
            );
            Ok(())
        }
        Err(error) => Err(format!(
            "failed to verify the quarantine directory {}: {error}",
            dir.display()
        )),
    }
}

/// Map a directory error to a clear message, elevating permission problems.
fn quarantine_dir_error(error: &std::io::Error, dir: &Path) -> String {
    if error.kind() == ErrorKind::PermissionDenied {
        format!(
            "quarantine requires administrator privileges: cannot use {}: {error}",
            dir.display()
        )
    } else {
        format!(
            "failed to prepare the quarantine directory {}: {error}",
            dir.display()
        )
    }
}

/// Whether the test-only ACL bypass is active (debug builds only).
fn insecure_quarantine_dir_allowed() -> bool {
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
    std::fs::create_dir_all(config.key_dir()).map_err(|error| {
        format!(
            "failed to create the key directory {}: {error}",
            config.key_dir().display()
        )
    })?;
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
