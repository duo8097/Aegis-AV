//! Bounded file reading, hashing and scan orchestration.
//!
//! Every file is opened, checked to be a regular file and read at most
//! `max_file_size` bytes through a fixed 1 MiB buffer. SHA-256 is computed
//! while streaming; at most `max_analysis_size` bytes are materialized for the
//! detection engine. Files that cannot be fully analyzed are never reported as
//! clean.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read as _};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use aegis_common::{Config, FileReport, ScanStatus, Sha256Digest, Verdict};
use aegis_detection::{DetectionEngine, EngineOutcome, ScanInput};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::walk::{walk, WalkEntry, WalkEntryKind, WalkError, WalkOptions};

/// Size of one streaming read buffer.
const READ_CHUNK: usize = 1024 * 1024;

/// Errors that abort a whole scan.
#[derive(Debug, Error)]
pub enum ScanError {
    /// Filesystem or setup failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// The directory walk failed.
    #[error("walk failed: {0}")]
    Walk(#[from] WalkError),
}

/// Result of scanning a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// One entry per file that was examined or skipped.
    pub files: Vec<FileReport>,
    /// Reparse points excluded by the walk policy. Informational only: they
    /// do not make the scan incomplete.
    pub excluded_reparse_points: usize,
    /// Informational notes about the walk (excluded paths, ...). They never
    /// affect the exit code.
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// Whether any file was classified malicious.
    #[must_use]
    pub fn has_malicious(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.verdict == Verdict::Malicious)
    }

    /// Whether any file could not be fully analyzed.
    #[must_use]
    pub fn has_incomplete(&self) -> bool {
        self.files
            .iter()
            .any(|file| file.status != ScanStatus::Complete)
    }
}

/// Hash in-memory bytes with SHA-256.
#[must_use]
pub fn hash_bytes(data: &[u8]) -> Sha256Digest {
    let digest = Sha256::digest(data);
    let mut bytes = [0u8; Sha256Digest::LENGTH];
    if let Some(target) = bytes.get_mut(..digest.len()) {
        target.copy_from_slice(&digest);
    }
    Sha256Digest::from_bytes(bytes)
}

/// Scan a file or directory tree with the given configuration and engine.
///
/// Directories are walked with the policy from `config` (`follow_links`,
/// depth cap). Reparse points excluded by the walk policy are informational
/// and produce no report - unless the root itself is one, which yields a
/// skipped report so the scan does not look successful. Unreadable entries and
/// depth-limit drops are likewise reported as skipped files. Every regular file
/// becomes one [`FileReport`], returned sorted by path.
///
/// # Errors
/// Returns [`ScanError`] when the scan cannot be started at all, for example
/// when the root path cannot be read.
pub fn scan_path(
    path: &Path,
    config: &Config,
    engine: &DetectionEngine,
) -> Result<ScanReport, ScanError> {
    scan_path_with(path, config, engine)
}

/// Generic implementation behind [`scan_path`].
fn scan_path_with<E: AnalysisEngine + ?Sized>(
    path: &Path,
    config: &Config,
    engine: &E,
) -> Result<ScanReport, ScanError> {
    let options = WalkOptions {
        follow_links: config.follow_links,
        ..WalkOptions::default()
    };
    let entries = walk(path, &options)?;
    Ok(scan_entries(
        entries,
        path,
        options.max_depth,
        config,
        engine,
    ))
}

/// Turn walk entries into a report.
///
/// Regular files are scanned. Unreadable entries and depth-limit drops become
/// `Skipped` reports, so an incomplete walk is never presented as a clean
/// scan. Excluded reparse points are informational and only counted.
fn scan_entries<E: AnalysisEngine + ?Sized>(
    entries: Vec<WalkEntry>,
    root: &Path,
    max_depth: usize,
    config: &Config,
    engine: &E,
) -> ScanReport {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut problems: Vec<FileReport> = Vec::new();
    let mut excluded_reparse_points: usize = 0;
    let mut warnings: Vec<String> = Vec::new();
    let mut root_kind: Option<WalkEntryKind> = None;

    for entry in entries {
        if entry.path == root && root_kind.is_none() {
            root_kind = Some(entry.kind.clone());
        }
        match entry.kind {
            WalkEntryKind::File => paths.push(entry.path),
            WalkEntryKind::Directory => {}
            WalkEntryKind::ExcludedReparsePoint => {
                excluded_reparse_points = excluded_reparse_points.saturating_add(1);
                warnings.push(format!("excluded reparse point: {}", entry.path.display()));
            }
            WalkEntryKind::Unreadable(reason) => {
                problems.push(skipped_file(&entry.path, None, reason));
            }
            WalkEntryKind::DepthLimit => {
                problems.push(skipped_file(
                    &entry.path,
                    None,
                    format!("directory exceeds max_depth ({max_depth}); contents not scanned"),
                ));
            }
        }
    }

    // An explicitly requested root that produced nothing scannable must not
    // look like a successful empty scan.
    match root_kind {
        Some(WalkEntryKind::ExcludedReparsePoint) => problems.push(skipped_file(
            root,
            None,
            "root is a reparse point excluded by the walk policy".to_owned(),
        )),
        Some(
            WalkEntryKind::File
            | WalkEntryKind::Directory
            | WalkEntryKind::Unreadable(_)
            | WalkEntryKind::DepthLimit,
        ) => {}
        None => problems.push(skipped_file(root, None, "not a regular file".to_owned())),
    }

    paths.sort();
    paths.dedup();

    let mut files = scan_files(&paths, config, engine);
    files.extend(problems);
    files.sort_by(|left, right| left.path.cmp(&right.path));

    ScanReport {
        files,
        excluded_reparse_points,
        warnings,
    }
}

/// The part of a detection engine the scan core depends on.
///
/// This is a private seam so tests can inject engine outcomes without
/// depending on the aggregation engine, which is owned by another workstream.
trait AnalysisEngine: Sync {
    fn analyze(&self, input: &ScanInput<'_>) -> EngineOutcome;

    /// Run only detectors that do not need the file contents.
    fn analyze_digest(&self, path: &Path, sha256: Sha256Digest) -> EngineOutcome;
}

impl AnalysisEngine for DetectionEngine {
    fn analyze(&self, input: &ScanInput<'_>) -> EngineOutcome {
        self.scan(input)
    }

    fn analyze_digest(&self, path: &Path, sha256: Sha256Digest) -> EngineOutcome {
        self.scan_digest(path, sha256)
    }
}

/// Scan `paths` with a bounded worker pool, returning reports sorted by path.
fn scan_files<E: AnalysisEngine + ?Sized>(
    paths: &[PathBuf],
    config: &Config,
    engine: &E,
) -> Vec<FileReport> {
    if paths.is_empty() {
        return Vec::new();
    }

    let workers = config.scan_workers().min(paths.len()).max(1);
    let queue: Mutex<VecDeque<PathBuf>> = Mutex::new(paths.iter().cloned().collect());
    let results: Mutex<Vec<FileReport>> = Mutex::new(Vec::with_capacity(paths.len()));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let next = queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front();
                let Some(path) = next else { break };
                let report = scan_file(&path, config, engine);
                results
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(report);
            });
        }
    });

    let mut files = results.into_inner().unwrap_or_else(PoisonError::into_inner);
    files.sort_by(|left, right| left.path.cmp(&right.path));
    files
}

/// Scan one regular file, never returning `Clean` for unanalyzed content.
fn scan_file<E: AnalysisEngine + ?Sized>(path: &Path, config: &Config, engine: &E) -> FileReport {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => return skipped_file(path, None, format!("read: {error}")),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return skipped_file(path, None, format!("metadata: {error}")),
    };
    if !metadata.is_file() {
        return skipped_file(path, Some(metadata.len()), "not a regular file".to_owned());
    }
    let size = metadata.len();
    if size > config.max_file_size {
        return skipped_file(
            path,
            Some(size),
            format!(
                "file exceeds max_file_size ({size} > {})",
                config.max_file_size
            ),
        );
    }

    stream_and_scan(&mut file, path, config, engine)
}

/// Stream-hash `file` and hand at most `max_analysis_size` bytes to `engine`.
fn stream_and_scan<E: AnalysisEngine + ?Sized>(
    file: &mut std::fs::File,
    path: &Path,
    config: &Config,
    engine: &E,
) -> FileReport {
    let mut hasher = Sha256::new();
    let mut analysis: Vec<u8> = Vec::new();
    let analysis_cap = usize::try_from(config.max_analysis_size).unwrap_or(usize::MAX);
    let mut buffer = vec![0u8; READ_CHUNK];
    let mut total: u64 = 0;
    // One byte past the limit lets us notice a file that grew after the
    // metadata check instead of hashing a truncated prefix as if complete.
    let mut reader = file.take(config.max_file_size.saturating_add(1));

    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return skipped_file(path, Some(total), format!("read: {error}")),
        };
        let read_u64 = u64::try_from(read).unwrap_or(u64::MAX);
        total = match total.checked_add(read_u64) {
            Some(total) => total,
            None => {
                return skipped_file(path, Some(total), "read: byte count overflow".to_owned());
            }
        };
        let chunk: &[u8] = buffer.get(..read).unwrap_or(&[]);
        hasher.update(chunk);
        let remaining = analysis_cap.saturating_sub(analysis.len());
        analysis.extend(chunk.iter().copied().take(remaining));
    }

    if total > config.max_file_size {
        return skipped_file(
            path,
            Some(total),
            format!(
                "file exceeds max_file_size (read {total} > {})",
                config.max_file_size
            ),
        );
    }

    let digest = hasher.finalize();
    let mut bytes = [0u8; Sha256Digest::LENGTH];
    if let Some(target) = bytes.get_mut(..digest.len()) {
        target.copy_from_slice(&digest);
    }
    let sha256 = Sha256Digest::from_bytes(bytes);

    let analysis_complete = u64::try_from(analysis.len()).is_ok_and(|len| len == total);
    if total > config.max_analysis_size || !analysis_complete {
        let reason = if total > config.max_analysis_size {
            format!(
                "file exceeds max_analysis_size ({total} > {}); PE/YARA analysis skipped",
                config.max_analysis_size
            )
        } else {
            "analysis buffer truncated; PE/YARA analysis skipped".to_owned()
        };
        return digest_only_report(path, sha256, total, reason, engine);
    }

    let input = ScanInput {
        path,
        data: &analysis,
        sha256,
    };
    // Defense in depth: a panicking detector must become a partial report,
    // not a lost worker or an abort.
    let outcome = match catch_unwind(AssertUnwindSafe(|| engine.analyze(&input))) {
        Ok(outcome) => outcome,
        Err(_) => {
            return FileReport {
                path: path.to_path_buf(),
                sha256: Some(sha256),
                size: Some(total),
                status: ScanStatus::Partial,
                verdict: Verdict::Unknown,
                detections: Vec::new(),
                errors: vec!["detection engine panicked".to_owned()],
            };
        }
    };

    let mut verdict = outcome.verdict;
    // An incomplete analysis can never claim the file is clean.
    if outcome.status != ScanStatus::Complete && verdict == Verdict::Clean {
        verdict = Verdict::Unknown;
    }

    FileReport {
        path: path.to_path_buf(),
        sha256: Some(sha256),
        size: Some(total),
        status: outcome.status,
        verdict,
        detections: outcome.detections,
        errors: outcome.errors,
    }
}

/// Report for a file whose contents were not (fully) analyzed.
///
/// Digest-only detectors still run, so hash signatures are not missed just
/// because PE/YARA analysis was skipped. The status is always `Partial` and a
/// clean digest outcome becomes `Unknown`: the contents were not analyzed.
fn digest_only_report<E: AnalysisEngine + ?Sized>(
    path: &Path,
    sha256: Sha256Digest,
    size: u64,
    reason: String,
    engine: &E,
) -> FileReport {
    let outcome = match catch_unwind(AssertUnwindSafe(|| engine.analyze_digest(path, sha256))) {
        Ok(outcome) => outcome,
        Err(_) => {
            return FileReport {
                path: path.to_path_buf(),
                sha256: Some(sha256),
                size: Some(size),
                status: ScanStatus::Partial,
                verdict: Verdict::Unknown,
                detections: Vec::new(),
                errors: vec![reason, "detection engine panicked".to_owned()],
            };
        }
    };

    let mut errors = outcome.errors;
    // The engine already explains why content detectors were skipped; keep the
    // scanner's reason only when the outcome does not mention it.
    let reason_recorded = errors.iter().any(|error| {
        error.contains("max_analysis_size") || error.contains("analysis buffer truncated")
    });
    if !reason_recorded {
        errors.push(reason);
    }

    let verdict = if outcome.verdict == Verdict::Clean {
        Verdict::Unknown
    } else {
        outcome.verdict
    };

    FileReport {
        path: path.to_path_buf(),
        sha256: Some(sha256),
        size: Some(size),
        status: ScanStatus::Partial,
        verdict,
        detections: outcome.detections,
        errors,
    }
}

/// A report for a file that was not analyzed at all.
fn skipped_file(path: &Path, size: Option<u64>, error: String) -> FileReport {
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aegis_common::{Confidence, Detection, DetectionSource, Severity};
    use aegis_detection::{DetectionError, Detector};
    use tempfile::TempDir;

    use super::*;

    /// Engine double: returns fixed outcomes and counts how often it ran.
    struct MockEngine {
        outcome: EngineOutcome,
        digest_outcome: EngineOutcome,
        calls: AtomicUsize,
        digest_calls: AtomicUsize,
    }

    impl MockEngine {
        fn new(outcome: EngineOutcome) -> Self {
            Self {
                digest_outcome: outcome.clone(),
                outcome,
                calls: AtomicUsize::new(0),
                digest_calls: AtomicUsize::new(0),
            }
        }

        fn clean() -> Self {
            Self::new(EngineOutcome {
                detections: Vec::new(),
                status: ScanStatus::Complete,
                verdict: Verdict::Clean,
                errors: Vec::new(),
            })
        }

        fn malicious() -> Self {
            Self::new(EngineOutcome {
                detections: vec![Detection {
                    rule_id: "test:malware".to_owned(),
                    name: "Test.Malware".to_owned(),
                    severity: Severity::High,
                    confidence: Confidence::new(90),
                    source: DetectionSource::Hash,
                    description: "mock malicious detection".to_owned(),
                }],
                status: ScanStatus::Complete,
                verdict: Verdict::Malicious,
                errors: Vec::new(),
            })
        }

        fn detector_error() -> Self {
            Self::new(EngineOutcome {
                detections: Vec::new(),
                status: ScanStatus::Partial,
                verdict: Verdict::Unknown,
                errors: vec!["mock detector failed".to_owned()],
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn digest_calls(&self) -> usize {
            self.digest_calls.load(Ordering::SeqCst)
        }
    }

    impl AnalysisEngine for MockEngine {
        fn analyze(&self, _input: &ScanInput<'_>) -> EngineOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }

        fn analyze_digest(&self, _path: &Path, _sha256: Sha256Digest) -> EngineOutcome {
            self.digest_calls.fetch_add(1, Ordering::SeqCst);
            self.digest_outcome.clone()
        }
    }

    /// Detector double that always fails, used with the real engine.
    struct FailingDetector;

    impl Detector for FailingDetector {
        fn name(&self) -> &'static str {
            "failing"
        }

        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError> {
            Err(DetectionError::Detector("mock failure".to_owned()))
        }
    }

    fn tempdir() -> TempDir {
        tempfile::tempdir().expect("temporary directory should be created")
    }

    fn write_file(dir: &TempDir, name: &str, contents: &[u8]) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, contents).expect("test file should be written");
        path
    }

    fn test_config() -> Config {
        Config::default()
    }

    fn limited_config(max_file_size: u64, max_analysis_size: u64) -> Config {
        Config {
            max_file_size,
            max_analysis_size,
            memory_budget: max_analysis_size.max(1),
            ..Config::default()
        }
    }

    #[test]
    fn hash_bytes_matches_known_vectors() {
        assert_eq!(
            hash_bytes(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash_bytes(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn scan_file_reports_clean_outcome() {
        let dir = tempdir();
        let path = write_file(&dir, "clean.bin", b"abc");
        let engine = MockEngine::clean();

        let report = scan_file(&path, &test_config(), &engine);
        assert_eq!(report.path, path);
        assert_eq!(report.status, ScanStatus::Complete);
        assert_eq!(report.verdict, Verdict::Clean);
        assert_eq!(report.size, Some(3));
        assert_eq!(report.sha256, Some(hash_bytes(b"abc")));
        assert!(report.detections.is_empty());
        assert!(report.errors.is_empty());
        assert_eq!(engine.calls(), 1);
    }

    #[test]
    fn scan_file_reports_malicious_outcome() {
        let dir = tempdir();
        let path = write_file(&dir, "bad.bin", b"malware");
        let engine = MockEngine::malicious();

        let report = scan_file(&path, &test_config(), &engine);
        assert_eq!(report.status, ScanStatus::Complete);
        assert_eq!(report.verdict, Verdict::Malicious);
        assert_eq!(report.detections.len(), 1);
        assert!(ScanReport {
            files: vec![report],
            excluded_reparse_points: 0,
            warnings: Vec::new(),
        }
        .has_malicious());
    }

    #[test]
    fn detector_error_yields_partial_never_clean() {
        let dir = tempdir();
        let path = write_file(&dir, "file.bin", b"data");
        let engine = MockEngine::detector_error();

        let report = scan_file(&path, &test_config(), &engine);
        assert_eq!(report.status, ScanStatus::Partial);
        assert_ne!(report.verdict, Verdict::Clean);
        assert_eq!(report.verdict, Verdict::Unknown);
        assert_eq!(report.errors, vec!["mock detector failed".to_owned()]);
    }

    #[test]
    fn partial_status_forces_clean_verdict_to_unknown() {
        let dir = tempdir();
        let path = write_file(&dir, "file.bin", b"data");
        let engine = MockEngine::new(EngineOutcome {
            detections: Vec::new(),
            status: ScanStatus::Partial,
            verdict: Verdict::Clean,
            errors: vec!["a detector was skipped".to_owned()],
        });

        let report = scan_file(&path, &test_config(), &engine);
        assert_eq!(report.status, ScanStatus::Partial);
        assert_eq!(report.verdict, Verdict::Unknown);
    }

    #[test]
    fn oversized_file_is_skipped_without_reading() {
        let dir = tempdir();
        let path = write_file(&dir, "big.bin", &[0u8; 10]);
        let engine = MockEngine::malicious();

        let report = scan_file(&path, &limited_config(4, 4), &engine);
        assert_eq!(report.status, ScanStatus::Skipped);
        assert_eq!(report.verdict, Verdict::Unknown);
        assert_eq!(report.sha256, None);
        assert_eq!(report.size, Some(10));
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("max_file_size")),
            "unexpected errors: {:?}",
            report.errors
        );
        assert_eq!(engine.calls(), 0, "an oversized file must not be analyzed");
        assert_eq!(engine.digest_calls(), 0);
    }

    #[test]
    fn file_between_limits_runs_digest_detectors_and_stays_partial() {
        let dir = tempdir();
        let contents = [7u8; 10];
        let path = write_file(&dir, "middle.bin", &contents);
        let engine = MockEngine::malicious();

        let report = scan_file(&path, &limited_config(100, 4), &engine);
        assert_eq!(report.status, ScanStatus::Partial);
        assert_eq!(
            report.verdict,
            Verdict::Malicious,
            "hash detections above the analysis limit must be kept"
        );
        assert_ne!(report.verdict, Verdict::Clean);
        assert_eq!(report.sha256, Some(hash_bytes(&contents)));
        assert_eq!(report.size, Some(10));
        assert_eq!(report.detections.len(), 1);
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("max_analysis_size")),
            "unexpected errors: {:?}",
            report.errors
        );
        assert_eq!(
            engine.calls(),
            0,
            "PE/YARA detectors must not run between the limits"
        );
        assert_eq!(
            engine.digest_calls(),
            1,
            "digest detectors must still run between the limits"
        );
    }

    #[test]
    fn file_between_limits_with_clean_digest_is_unknown_not_clean() {
        let dir = tempdir();
        let path = write_file(&dir, "middle.bin", &[7u8; 10]);
        let engine = MockEngine::clean();

        let report = scan_file(&path, &limited_config(100, 4), &engine);
        assert_eq!(report.status, ScanStatus::Partial);
        assert_eq!(report.verdict, Verdict::Unknown);
        assert_eq!(engine.digest_calls(), 1);
    }

    #[test]
    fn unreadable_path_is_skipped() {
        let dir = tempdir();
        let missing = dir.path().join("missing.bin");
        let engine = MockEngine::clean();

        let report = scan_file(&missing, &test_config(), &engine);
        assert_eq!(report.status, ScanStatus::Skipped);
        assert_eq!(report.verdict, Verdict::Unknown);
        assert_eq!(report.sha256, None);
        assert!(
            report.errors.iter().any(|error| error.contains("read")),
            "unexpected errors: {:?}",
            report.errors
        );
        assert_eq!(engine.calls(), 0);
    }

    #[test]
    fn empty_file_is_analyzed() {
        let dir = tempdir();
        let path = write_file(&dir, "empty.bin", b"");
        let engine = MockEngine::clean();

        let report = scan_file(&path, &test_config(), &engine);
        assert_eq!(report.size, Some(0));
        assert_eq!(report.sha256, Some(hash_bytes(b"")));
        assert_eq!(engine.calls(), 1);
    }

    #[test]
    fn large_file_hash_matches_in_memory_hash() {
        let dir = tempdir();
        // More than one 1 MiB read chunk, plus a partial tail.
        let contents: Vec<u8> = (0..(2 * READ_CHUNK + 123))
            .map(|index| u8::try_from(index % 251).unwrap_or(0))
            .collect();
        let path = write_file(&dir, "large.bin", &contents);
        let engine = MockEngine::clean();

        let report = scan_file(&path, &test_config(), &engine);
        assert_eq!(report.status, ScanStatus::Complete);
        assert_eq!(report.sha256, Some(hash_bytes(&contents)));
        assert_eq!(report.size, Some(contents.len() as u64));
    }

    #[test]
    fn scan_path_walks_a_directory_tree() {
        let dir = tempdir();
        std::fs::create_dir(dir.path().join("sub")).expect("subdirectory");
        let first = dir.path().join("a.txt");
        let second = dir.path().join("sub").join("b.txt");
        std::fs::write(&first, b"a").expect("file");
        std::fs::write(&second, b"b").expect("nested file");

        let engine = MockEngine::clean();
        let report =
            scan_path_with(dir.path(), &test_config(), &engine).expect("scan should succeed");
        let paths: Vec<PathBuf> = report.files.iter().map(|file| file.path.clone()).collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted, "reports must be sorted by path");
        assert_eq!(paths, vec![first, second]);
        assert_eq!(engine.calls(), 2);
    }

    #[test]
    fn scan_path_of_a_file_reports_it() {
        let dir = tempdir();
        let path = write_file(&dir, "single.bin", b"data");
        let engine = MockEngine::clean();

        let report = scan_path_with(&path, &test_config(), &engine).expect("scan should succeed");
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, path);
    }

    #[test]
    fn scan_path_of_an_empty_directory_reports_nothing() {
        let dir = tempdir();
        let engine = MockEngine::clean();

        let report =
            scan_path_with(dir.path(), &test_config(), &engine).expect("scan should succeed");
        assert!(report.files.is_empty());
        assert!(!report.has_malicious());
        assert!(!report.has_incomplete());
        assert_eq!(engine.calls(), 0);
    }

    #[test]
    fn scan_path_of_a_missing_root_is_an_error() {
        let dir = tempdir();
        let missing = dir.path().join("missing");
        let engine = MockEngine::clean();

        match scan_path_with(&missing, &test_config(), &engine) {
            Err(ScanError::Walk(_)) => {}
            other => panic!("expected ScanError::Walk, got {other:?}"),
        }
    }

    /// Create a symbolic link to `target`, or return the platform error.
    fn file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, link);
            Err(std::io::Error::other("symbolic links are unsupported"))
        }
    }

    #[test]
    fn excluded_reparse_points_do_not_produce_reports() {
        let dir = tempdir();
        let target = write_file(&dir, "target.txt", b"data");
        let link = dir.path().join("link.txt");
        if let Err(error) = file_symlink(&target, &link) {
            eprintln!("skipping excluded_reparse_points_do_not_produce_reports: {error}");
            return;
        }

        let engine = MockEngine::clean();
        let report =
            scan_path_with(dir.path(), &test_config(), &engine).expect("scan should succeed");
        assert_eq!(report.files.len(), 1, "only the real file is scanned");
        assert_eq!(report.files[0].path, target);
        assert_eq!(report.excluded_reparse_points, 1);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("link.txt")),
            "the exclusion must be surfaced informationally: {:?}",
            report.warnings
        );
    }

    #[test]
    fn excluded_root_produces_a_skipped_report() {
        let dir = tempdir();
        let target = write_file(&dir, "target.txt", b"data");
        let link = dir.path().join("link.txt");
        if let Err(error) = file_symlink(&target, &link) {
            eprintln!("skipping excluded_root_produces_a_skipped_report: {error}");
            return;
        }

        let engine = MockEngine::clean();
        let report = scan_path_with(&link, &test_config(), &engine).expect("scan should succeed");
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, link);
        assert_eq!(report.files[0].status, ScanStatus::Skipped);
        assert_eq!(report.files[0].verdict, Verdict::Unknown);
        assert!(!report.files[0].errors.is_empty());
        assert!(report.has_incomplete(), "an excluded root must exit 5");
        assert_eq!(report.excluded_reparse_points, 1);
        assert_eq!(engine.calls(), 0);
    }

    #[test]
    fn root_without_any_entry_is_a_skipped_report() {
        let dir = tempdir();
        let engine = MockEngine::clean();

        // A root that is neither a file, a directory nor a link (for example a
        // device) yields no walk entry.
        let report = scan_entries(Vec::new(), dir.path(), 64, &test_config(), &engine);
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, dir.path());
        assert_eq!(report.files[0].status, ScanStatus::Skipped);
        assert_eq!(report.files[0].verdict, Verdict::Unknown);
        assert!(report.has_incomplete(), "an unscannable root must exit 5");
    }

    #[test]
    fn depth_limit_entries_become_skipped_reports() {
        let dir = tempdir();
        let deep = dir.path().join("deep");
        std::fs::create_dir(&deep).expect("deep directory");
        let entries = vec![
            WalkEntry {
                path: dir.path().to_path_buf(),
                kind: WalkEntryKind::Directory,
            },
            WalkEntry {
                path: deep.clone(),
                kind: WalkEntryKind::Directory,
            },
            WalkEntry {
                path: deep.clone(),
                kind: WalkEntryKind::DepthLimit,
            },
        ];
        let engine = MockEngine::clean();

        let report = scan_entries(entries, dir.path(), 1, &test_config(), &engine);
        assert!(
            report.files.iter().any(|file| file.path == deep
                && file.status == ScanStatus::Skipped
                && file.verdict == Verdict::Unknown
                && file.errors.iter().any(|error| error.contains("max_depth"))),
            "depth-limit drops must be reported: {:?}",
            report.files
        );
        assert!(report.has_incomplete());
        assert_eq!(engine.calls(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn unreadable_nested_directory_is_reported_as_skipped() {
        let dir = tempdir();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("locked directory");
        let Some(_denied) = crate::test_support::DeniedRead::new(&locked) else {
            eprintln!(
                "skipping unreadable_nested_directory_is_reported_as_skipped: could not deny read access"
            );
            return;
        };
        if std::fs::read_dir(&locked).is_ok() {
            eprintln!(
                "skipping unreadable_nested_directory_is_reported_as_skipped: the deny ACE did not take effect"
            );
            return;
        }

        let engine = MockEngine::clean();
        let report =
            scan_path_with(dir.path(), &test_config(), &engine).expect("scan should succeed");
        assert!(
            report.files.iter().any(|file| file.path == locked
                && file.status == ScanStatus::Skipped
                && file.verdict == Verdict::Unknown
                && !file.errors.is_empty()),
            "an unreadable directory must become a skipped report: {:?}",
            report.files
        );
        assert!(report.has_incomplete());
    }

    #[test]
    fn incomplete_reports_are_never_clean() {
        let dir = tempdir();
        let oversized = write_file(&dir, "oversized.bin", &[0u8; 10]);
        let middle = write_file(&dir, "middle.bin", &[1u8; 6]);
        let config = limited_config(8, 4);
        let engine = MockEngine::clean();

        let oversized_report = scan_file(&oversized, &config, &engine);
        let middle_report = scan_file(&middle, &config, &engine);
        let missing_report = scan_file(&dir.path().join("missing.bin"), &config, &engine);

        for report in [oversized_report, middle_report, missing_report] {
            assert_ne!(report.status, ScanStatus::Complete);
            assert_ne!(report.verdict, Verdict::Clean);
            assert_eq!(report.verdict, Verdict::Unknown);
            assert!(!report.errors.is_empty());
        }
    }

    #[test]
    fn worker_pool_is_bounded_and_reports_every_file_once() {
        let dir = tempdir();
        for index in 0..8 {
            write_file(&dir, &format!("file-{index}.bin"), b"data");
        }
        // Eight bytes of budget and four bytes of analysis size derive one worker.
        let config = Config {
            max_file_size: 1024,
            max_analysis_size: 4,
            memory_budget: 8,
            ..Config::default()
        };
        assert_eq!(config.scan_workers(), 1);
        let engine = MockEngine::clean();

        let report = scan_path_with(dir.path(), &config, &engine).expect("scan should succeed");
        assert_eq!(report.files.len(), 8);
        assert_eq!(engine.calls(), 8);
    }

    #[test]
    fn failing_detector_never_yields_clean() {
        let dir = tempdir();
        let path = write_file(&dir, "file.bin", b"data");
        let mut engine = DetectionEngine::new();
        engine.register(Box::new(FailingDetector));

        let report = scan_path(&path, &test_config(), &engine).expect("scan should succeed");
        assert_eq!(report.files.len(), 1);
        assert_ne!(report.files[0].status, ScanStatus::Complete);
        assert_ne!(report.files[0].verdict, Verdict::Clean);
    }
}
