//! YARA-X integration.
//!
//! Rule files are semi-trusted input (curated and reviewed); scanned files are
//! untrusted. Loading bounds how much rule text is read, scanning bounds how
//! long it may run and how many matches are kept, and malformed rule metadata
//! never panics.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aegis_common::{Confidence, Detection, DetectionSource, Severity};
use thiserror::Error;

use crate::engine::{DetectionError, Detector, ScanInput};

/// Maximum size of a single rule file.
const MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum combined size of all rule files loaded from a directory.
const MAX_TOTAL_RULE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of rule files loaded from a directory.
const MAX_RULE_FILES: usize = 4096;
/// Maximum directory nesting below the rule root.
const MAX_RULE_DEPTH: usize = 32;
/// Maximum size of in-memory rule text handed to [`compile_rules`] or
/// [`YaraDetector::from_source`].
const MAX_INLINE_RULE_BYTES: usize = 1024 * 1024;
/// Longest description copied from rule metadata, in characters.
const MAX_DESCRIPTION_CHARS: usize = 512;

/// Rule-id of the synthetic detection appended when the match cap hides rules.
const MATCH_LIMIT_RULE_ID: &str = "yara:match-limit";

/// Loader bounds, grouped so tests can exercise them with small values.
#[derive(Debug, Clone, Copy)]
struct LoadLimits {
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_files: usize,
    max_depth: usize,
}

/// The production loader bounds.
const LOAD_LIMITS: LoadLimits = LoadLimits {
    max_file_bytes: MAX_RULE_FILE_BYTES,
    max_total_bytes: MAX_TOTAL_RULE_BYTES,
    max_files: MAX_RULE_FILES,
    max_depth: MAX_RULE_DEPTH,
};

/// Severity assumed when a rule carries no usable `severity` metadata.
const DEFAULT_SEVERITY: Severity = Severity::Medium;
/// Confidence assumed when a rule carries no usable `confidence` metadata.
const DEFAULT_CONFIDENCE: u8 = 60;

/// Resource limits for rule compilation and scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraLimits {
    /// Maximum time spent scanning one file.
    pub timeout: Duration,
    /// Maximum number of matching rules reported per file; `0` means unlimited.
    ///
    /// When non-zero this is also passed to
    /// `yara_x::Scanner::max_matches_per_pattern`, because YARA-X offers no
    /// reporting-only cap. That per-pattern cap limits how many matches are
    /// tracked, so a rule that counts matches (`#a > n`) can evaluate
    /// differently under a small cap. When the cap truncates the reported rules,
    /// a synthetic `yara:match-limit` detection is appended so truncation is
    /// never silent.
    pub max_matches: usize,
}

impl Default for YaraLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            max_matches: 1024,
        }
    }
}

/// Errors from rule loading or scanning.
#[derive(Debug, Error)]
pub enum YaraError {
    /// Filesystem failure while loading rules.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// YARA compilation or scan failure.
    #[error("{0}")]
    Yara(String),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Compiled YARA rules.
pub struct YaraDetector {
    rules: yara_x::Rules,
    /// Limits applied to every scan.
    pub limits: YaraLimits,
}

impl YaraDetector {
    /// Compile every `.yar`/`.yara` file under `dir`.
    ///
    /// Files are visited in sorted order, symlinks are not followed, and the
    /// total amount of rule text read is bounded. An empty directory yields a
    /// detector with no rules.
    ///
    /// # Errors
    /// Returns [`YaraError`] if rules cannot be read or compiled.
    pub fn load(dir: &Path, limits: YaraLimits) -> Result<Self, YaraError> {
        Self::load_with_limits(dir, limits, LOAD_LIMITS)
    }

    /// [`Self::load`] with explicit loader bounds, so tests can use small ones.
    fn load_with_limits(
        dir: &Path,
        limits: YaraLimits,
        load_limits: LoadLimits,
    ) -> Result<Self, YaraError> {
        let files = collect_rule_files(dir, &load_limits)?;
        let mut compiler = yara_x::Compiler::new();
        // `include` resolves against the process cwd and reads without a size
        // bound, bypassing the caps below (and doing filesystem I/O inside the
        // compile fuzz target), so it is always disabled.
        compiler.enable_includes(false);
        let mut total = 0_u64;

        for file in files {
            let remaining = load_limits
                .max_total_bytes
                .checked_sub(total)
                .ok_or_else(|| YaraError::Yara("rule set size limit exceeded".to_owned()))?;
            let bytes = read_rule_file(&file, remaining, &load_limits)?;
            let read = u64::try_from(bytes.len())
                .map_err(|_| YaraError::Yara("rule file length overflow".to_owned()))?;
            total = total
                .checked_add(read)
                .ok_or_else(|| YaraError::Yara("rule set size limit exceeded".to_owned()))?;

            let source =
                yara_x::SourceCode::from(bytes.as_slice()).with_origin(file.display().to_string());
            compiler
                .add_source(source)
                .map_err(|err| YaraError::Yara(err.to_string()))?;
        }

        Ok(Self {
            rules: compiler.build(),
            limits,
        })
    }

    /// Compile in-memory rule text, keeping the result usable for scanning.
    ///
    /// # Errors
    /// Returns [`YaraError`] if the source is too large or does not compile.
    pub fn from_source(source: &[u8], limits: YaraLimits) -> Result<Self, YaraError> {
        Ok(Self {
            rules: compile_source(source)?,
            limits,
        })
    }

    /// Scan `data` and convert matching rules into detections.
    fn scan_bytes(&self, data: &[u8]) -> Result<Vec<Detection>, YaraError> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(self.limits.timeout);
        // YARA-X has no reporting-only cap: `max_matches_per_pattern` also
        // bounds tracked matches, so it can change count-based conditions and
        // `0` would reject every match. Only set it when a cap was requested;
        // `0` means unlimited (see `YaraLimits::max_matches`).
        if self.limits.max_matches > 0 {
            scanner.max_matches_per_pattern(self.limits.max_matches);
        }

        let results = scanner.scan(data).map_err(|err| match err {
            yara_x::ScanError::Timeout => YaraError::Yara("scan timed out".to_owned()),
            other => YaraError::Yara(other.to_string()),
        })?;

        let cap = self.limits.max_matches;
        let mut detections = Vec::new();
        let mut truncated = false;
        for rule in results.matching_rules() {
            if cap > 0 && detections.len() >= cap {
                truncated = true;
                break;
            }
            detections.push(detection_from_rule(&rule));
        }
        if truncated {
            detections.push(match_limit_detection(cap));
        }
        Ok(detections)
    }
}

impl Detector for YaraDetector {
    fn name(&self) -> &'static str {
        "yara"
    }

    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError> {
        self.scan_bytes(input.data)
            .map_err(|err| DetectionError::Detector(format!("yara: {err}")))
    }
}

/// Compile rule text without keeping the compiled rules.
///
/// Intended for the `yara_compile` fuzz target: arbitrary bytes must be
/// rejected cleanly and must never cause a panic in our own code.
///
/// # Errors
/// Returns [`YaraError`] if the source is too large or does not compile.
pub fn compile_rules(source: &[u8]) -> Result<(), YaraError> {
    let _rules = compile_source(source)?;
    Ok(())
}

fn compile_source(source: &[u8]) -> Result<yara_x::Rules, YaraError> {
    if source.len() > MAX_INLINE_RULE_BYTES {
        return Err(YaraError::Yara(format!(
            "rule source exceeds {MAX_INLINE_RULE_BYTES} bytes"
        )));
    }
    let mut compiler = yara_x::Compiler::new();
    // See `YaraDetector::load_with_limits`: includes are unbounded filesystem
    // reads resolved against the process cwd, so they stay disabled here too.
    compiler.enable_includes(false);
    compiler
        .add_source(source)
        .map_err(|err| YaraError::Yara(err.to_string()))?;
    Ok(compiler.build())
}

/// Synthetic detection that makes match-cap truncation visible.
fn match_limit_detection(limit: usize) -> Detection {
    Detection {
        rule_id: MATCH_LIMIT_RULE_ID.to_owned(),
        name: "YARA match limit reached".to_owned(),
        severity: Severity::Info,
        confidence: Confidence::new(0),
        source: DetectionSource::Yara,
        description: format!(
            "YARA match limit of {limit} reached; additional matching rules were omitted"
        ),
    }
}

/// Convert one matching YARA rule into a [`Detection`].
///
/// Metadata is optional and semi-trusted: unknown keys, unexpected value
/// types and out-of-range numbers are ignored in favour of conservative
/// defaults.
fn detection_from_rule(rule: &yara_x::Rule<'_, '_>) -> Detection {
    let identifier = rule.identifier();
    let mut severity = None;
    let mut confidence = None;
    let mut description = None;

    for (key, value) in rule.metadata() {
        match key {
            "severity" if severity.is_none() => severity = severity_from_meta(&value),
            "confidence" if confidence.is_none() => confidence = confidence_from_meta(&value),
            "description" if description.is_none() => {
                description = description_from_meta(&value);
            }
            _ => {}
        }
    }

    Detection {
        rule_id: identifier.to_owned(),
        name: identifier.to_owned(),
        severity: severity.unwrap_or(DEFAULT_SEVERITY),
        confidence: Confidence::new(confidence.unwrap_or(DEFAULT_CONFIDENCE)),
        source: DetectionSource::Yara,
        description: description.unwrap_or_else(|| format!("YARA rule {identifier} matched")),
    }
}

fn severity_from_meta(value: &yara_x::MetaValue<'_>) -> Option<Severity> {
    match value {
        yara_x::MetaValue::String(text) => severity_from_str(text),
        yara_x::MetaValue::Integer(number) => {
            u8::try_from(*number).ok().and_then(Severity::from_u8)
        }
        _ => None,
    }
}

fn severity_from_str(text: &str) -> Option<Severity> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("info") {
        Some(Severity::Info)
    } else if text.eq_ignore_ascii_case("low") {
        Some(Severity::Low)
    } else if text.eq_ignore_ascii_case("medium") {
        Some(Severity::Medium)
    } else if text.eq_ignore_ascii_case("high") {
        Some(Severity::High)
    } else if text.eq_ignore_ascii_case("critical") {
        Some(Severity::Critical)
    } else {
        text.parse::<u8>().ok().and_then(Severity::from_u8)
    }
}

fn confidence_from_meta(value: &yara_x::MetaValue<'_>) -> Option<u8> {
    let number = match value {
        yara_x::MetaValue::Integer(number) => u8::try_from(*number).ok(),
        yara_x::MetaValue::String(text) => text.trim().parse::<u8>().ok(),
        _ => None,
    };
    number.filter(|value| *value <= Confidence::MAX)
}

fn description_from_meta(value: &yara_x::MetaValue<'_>) -> Option<String> {
    match value {
        yara_x::MetaValue::String(text) if !text.trim().is_empty() => {
            Some(text.chars().take(MAX_DESCRIPTION_CHARS).collect())
        }
        _ => None,
    }
}

/// Walk `dir` iteratively and return all rule files in sorted order.
fn collect_rule_files(dir: &Path, limits: &LoadLimits) -> Result<Vec<PathBuf>, YaraError> {
    let mut files = Vec::new();
    let mut pending = vec![(dir.to_path_buf(), 0_usize)];

    while let Some((current, depth)) = pending.pop() {
        if depth > limits.max_depth {
            return Err(YaraError::Yara(format!(
                "rule directory nesting exceeds {} levels",
                limits.max_depth
            )));
        }

        let mut entries = Vec::new();
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                entries.push(entry.path());
            } else if file_type.is_file() && is_rule_file(&entry.path()) {
                files.push(entry.path());
            }
        }

        if files.len() > limits.max_files {
            return Err(YaraError::Yara(format!(
                "more than {} rule files",
                limits.max_files
            )));
        }

        entries.sort();
        for path in entries.into_iter().rev() {
            pending.push((path, depth.saturating_add(1)));
        }
    }

    files.sort();
    Ok(files)
}

fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("yar") || extension.eq_ignore_ascii_case("yara")
        })
}

/// Read one rule file, never exceeding `remaining` bytes (the caller's share
/// of the total budget) or `LoadLimits::max_file_bytes`.
fn read_rule_file(path: &Path, remaining: u64, limits: &LoadLimits) -> Result<Vec<u8>, YaraError> {
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(YaraError::Yara(format!(
            "rule path is not a regular file: {}",
            path.display()
        )));
    }

    let allowed = metadata.len().min(remaining).min(limits.max_file_bytes);
    if metadata.len() > allowed {
        return Err(YaraError::Yara(format!(
            "rule file exceeds the size limit: {}",
            path.display()
        )));
    }

    let mut bytes = Vec::new();
    file.take(allowed.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > allowed {
        return Err(YaraError::Yara(format!(
            "rule file exceeds the size limit: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    use aegis_common::{Confidence, DetectionSource, Severity, Sha256Digest};

    use super::{
        collect_rule_files, compile_rules, LoadLimits, YaraDetector, YaraError, YaraLimits,
        LOAD_LIMITS, MATCH_LIMIT_RULE_ID, MAX_INLINE_RULE_BYTES,
    };
    use crate::engine::{Detector, ScanInput};

    /// The EICAR test marker, assembled at runtime so it is never committed.
    fn eicar_marker() -> String {
        [
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}",
            "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat()
    }

    fn eicar_rule() -> String {
        let marker = eicar_marker().replace('\\', "\\\\");
        format!("rule eicar_test {{ strings: $e = \"{marker}\" condition: $e }}")
    }

    fn input_for(data: &[u8]) -> ScanInput<'_> {
        ScanInput {
            path: Path::new("test.bin"),
            data,
            sha256: Sha256Digest::from_bytes([0; 32]),
        }
    }

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        path.push(format!(
            "aegis-detection-{tag}-{}-{nanos}",
            std::process::id()
        ));
        path
    }

    /// Write a rule file, creating parent directories as needed.
    fn write_rule(dir: &Path, relative: &str, source: &str) {
        let path = dir.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create rule directory");
        }
        std::fs::write(path, source).expect("write rule file");
    }

    /// Assert that loading failed with a [`YaraError::Yara`] mentioning `needle`.
    fn expect_yara_error(result: Result<YaraDetector, YaraError>, needle: &str) {
        match result {
            Err(YaraError::Yara(message)) => {
                assert!(message.contains(needle), "unexpected error: {message}");
            }
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("expected an error containing {needle:?}"),
        }
    }

    /// Serializes the one test that changes the process working directory.
    static CWD_LOCK: Mutex<()> = Mutex::new(());

    /// Restores the original working directory when dropped.
    struct CurrentDirGuard {
        original: PathBuf,
    }

    impl CurrentDirGuard {
        fn enter(dir: &Path) -> Self {
            let original = std::env::current_dir().expect("current directory");
            std::env::set_current_dir(dir).expect("enter temp directory");
            Self { original }
        }
    }

    impl Drop for CurrentDirGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.original);
        }
    }

    #[test]
    fn eicar_rule_detects_marker() {
        let detector = YaraDetector::from_source(eicar_rule().as_bytes(), YaraLimits::default())
            .expect("EICAR rule compiles");
        let marker = eicar_marker();
        let detections = detector
            .detect(&input_for(marker.as_bytes()))
            .expect("scan succeeds");

        assert_eq!(detections.len(), 1);
        let detection = &detections[0];
        assert_eq!(detection.rule_id, "eicar_test");
        assert_eq!(detection.name, "eicar_test");
        assert_eq!(detection.source, DetectionSource::Yara);
        assert_eq!(detection.severity, Severity::Medium);
        assert_eq!(detection.confidence, Confidence::new(60));

        let clean = detector
            .detect(&input_for(b"harmless"))
            .expect("scan succeeds");
        assert!(clean.is_empty());
    }

    #[test]
    fn malformed_rules_are_rejected() {
        assert!(compile_rules(b"rule broken { strings: $a = ").is_err());
        assert!(YaraDetector::from_source(b"this is not yara", YaraLimits::default()).is_err());
    }

    #[test]
    fn oversized_rule_source_is_rejected() {
        let source = vec![b'a'; MAX_INLINE_RULE_BYTES + 1];
        assert!(compile_rules(&source).is_err());
    }

    #[test]
    fn empty_directory_yields_zero_rules() {
        let dir = unique_temp_dir("empty");
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let detector = YaraDetector::load(&dir, YaraLimits::default()).expect("loads");
        let detections = detector
            .detect(&input_for(b"anything"))
            .expect("scan succeeds");
        assert!(detections.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_rule_files_from_directory() {
        let dir = unique_temp_dir("load");
        let nested = dir.join("nested");
        std::fs::create_dir_all(&nested).expect("create temp dir");
        std::fs::write(dir.join("eicar.yar"), eicar_rule()).expect("write rule");
        std::fs::write(dir.join("ignored.txt"), "rule ignored { condition: true }")
            .expect("write ignored file");
        std::fs::write(
            nested.join("nested.yara"),
            r#"rule nested_rule { strings: $n = "nested-only" condition: $n }"#,
        )
        .expect("write nested rule");

        let detector = YaraDetector::load(&dir, YaraLimits::default()).expect("loads");
        let marker = eicar_marker();
        let detections = detector
            .detect(&input_for(marker.as_bytes()))
            .expect("scan succeeds");
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].rule_id, "eicar_test");

        let nested = detector
            .detect(&input_for(b"nested-only"))
            .expect("scan succeeds");
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].rule_id, "nested_rule");

        let nothing = detector
            .detect(&input_for(b"nothing"))
            .expect("scan succeeds");
        assert!(nothing.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_reports_compile_errors() {
        let dir = unique_temp_dir("bad");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(dir.join("broken.yar"), "rule broken {").expect("write broken rule");

        let result = YaraDetector::load(&dir, YaraLimits::default());
        assert!(result.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_maps_to_detection_fields() {
        let source = br#"
rule meta_rule {
  meta:
    severity = "high"
    confidence = 85
    description = "Suspicious test rule"
  condition:
    true
}
"#;
        let detector =
            YaraDetector::from_source(source, YaraLimits::default()).expect("rule compiles");
        let detections = detector.detect(&input_for(b"")).expect("scan succeeds");

        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].severity, Severity::High);
        assert_eq!(detections[0].confidence, Confidence::new(85));
        assert_eq!(detections[0].description, "Suspicious test rule");
    }

    #[test]
    fn numeric_metadata_is_accepted() {
        let source = br#"
rule numeric_rule {
  meta:
    severity = 4
    confidence = "100"
  condition:
    true
}
"#;
        let detector =
            YaraDetector::from_source(source, YaraLimits::default()).expect("rule compiles");
        let detections = detector.detect(&input_for(b"")).expect("scan succeeds");

        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].severity, Severity::Critical);
        assert_eq!(detections[0].confidence, Confidence::new(100));
        assert_eq!(detections[0].description, "YARA rule numeric_rule matched");
    }

    #[test]
    fn malformed_metadata_falls_back_to_defaults() {
        let source = br#"
rule bad_meta {
  meta:
    severity = 99
    confidence = "not a number"
    description = 1234
  condition:
    true
}
"#;
        let detector =
            YaraDetector::from_source(source, YaraLimits::default()).expect("rule compiles");
        let detections = detector.detect(&input_for(b"")).expect("scan succeeds");

        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].severity, Severity::Medium);
        assert_eq!(detections[0].confidence, Confidence::new(60));
        assert_eq!(detections[0].description, "YARA rule bad_meta matched");
    }

    #[test]
    fn match_cap_truncation_is_reported() {
        let source = br#"
rule one { condition: true }
rule two { condition: true }
rule three { condition: true }
"#;
        let limits = YaraLimits {
            timeout: Duration::from_secs(5),
            max_matches: 2,
        };
        let detector = YaraDetector::from_source(source, limits).expect("rules compile");
        let detections = detector.detect(&input_for(b"")).expect("scan succeeds");

        assert_eq!(detections.len(), 3);
        let (marker, reported) = detections.split_last().expect("non-empty");
        assert_eq!(marker.rule_id, MATCH_LIMIT_RULE_ID);
        assert_eq!(marker.source, DetectionSource::Yara);
        assert_eq!(marker.severity, Severity::Info);
        assert_eq!(marker.confidence, Confidence::new(0));
        assert!(marker.description.contains('2'));

        assert_eq!(reported.len(), 2);
        let mut ids: Vec<&str> = reported.iter().map(|d| d.rule_id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().all(|id| matches!(*id, "one" | "two" | "three")));
    }

    #[test]
    fn zero_match_cap_is_unlimited() {
        let source = br#"
rule one { condition: true }
rule two { condition: true }
rule three { condition: true }
"#;
        let limits = YaraLimits {
            timeout: Duration::from_secs(5),
            max_matches: 0,
        };
        let detector = YaraDetector::from_source(source, limits).expect("rules compile");
        let detections = detector.detect(&input_for(b"")).expect("scan succeeds");

        assert_eq!(detections.len(), 3);
        assert!(detections.iter().all(|d| d.rule_id != MATCH_LIMIT_RULE_ID));
    }

    #[test]
    fn zero_match_cap_keeps_count_based_conditions() {
        // A non-zero `max_matches` is also a per-pattern cap, which can hide
        // occurrences from `#a`; `0` leaves YARA-X's default tracking intact.
        let source = br#"
rule counted {
  strings: $a = "ab"
  condition: #a == 3
}
"#;
        let limits = YaraLimits {
            timeout: Duration::from_secs(5),
            max_matches: 0,
        };
        let detector = YaraDetector::from_source(source, limits).expect("rules compile");
        let detections = detector
            .detect(&input_for(b"ababab"))
            .expect("scan succeeds");

        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].rule_id, "counted");
    }

    #[test]
    fn include_is_rejected_even_when_file_exists() {
        let _lock = CWD_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = unique_temp_dir("include");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        write_rule(&dir, "x.yar", "rule included { condition: true }");
        write_rule(
            &dir,
            "outer.yar",
            "include \"x.yar\"\nrule outer { condition: true }",
        );
        let _cwd = CurrentDirGuard::enter(&dir);

        let inline = compile_rules(b"include \"x.yar\"\nrule outer { condition: true }");
        assert!(
            inline.is_err(),
            "include must be rejected for inline sources"
        );

        let loaded = YaraDetector::load(&dir, YaraLimits::default());
        expect_yara_error(loaded, "include");

        drop(_cwd);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_oversized_single_rule_file() {
        let dir = unique_temp_dir("max-file");
        let source = format!(
            "rule big {{ condition: true }}\n{}",
            "// padding\n".repeat(8)
        );
        write_rule(&dir, "big.yar", &source);

        let limits = LoadLimits {
            max_file_bytes: 64,
            ..LOAD_LIMITS
        };
        expect_yara_error(
            YaraDetector::load_with_limits(&dir, YaraLimits::default(), limits),
            "size limit",
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_rule_set_over_total_size() {
        let dir = unique_temp_dir("max-total");
        write_rule(&dir, "a.yar", "rule a { condition: true }");
        write_rule(&dir, "b.yar", "rule b { condition: true }");

        let limits = LoadLimits {
            max_file_bytes: 1024,
            max_total_bytes: 40,
            ..LOAD_LIMITS
        };
        expect_yara_error(
            YaraDetector::load_with_limits(&dir, YaraLimits::default(), limits),
            "size limit",
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_too_many_rule_files() {
        let dir = unique_temp_dir("max-files");
        for name in ["a", "b", "c"] {
            write_rule(
                &dir,
                &format!("{name}.yar"),
                &format!("rule {name} {{ condition: true }}"),
            );
        }

        let limits = LoadLimits {
            max_files: 2,
            ..LOAD_LIMITS
        };
        expect_yara_error(
            YaraDetector::load_with_limits(&dir, YaraLimits::default(), limits),
            "more than 2 rule files",
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_rule_directory_nesting() {
        let dir = unique_temp_dir("max-depth");
        write_rule(&dir, "a/b/c.yar", "rule c { condition: true }");

        let limits = LoadLimits {
            max_depth: 1,
            ..LOAD_LIMITS
        };
        expect_yara_error(
            YaraDetector::load_with_limits(&dir, YaraLimits::default(), limits),
            "nesting exceeds",
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nested_rule_files_are_collected_in_sorted_order() {
        let dir = unique_temp_dir("order");
        write_rule(&dir, "z.yar", "rule z { condition: true }");
        write_rule(&dir, "a.yar", "rule a { condition: true }");
        write_rule(&dir, "nested/m.yara", "rule m { condition: true }");
        write_rule(&dir, "nested/deep/b.yar", "rule b { condition: true }");
        write_rule(&dir, "ignored.txt", "not a rule");

        let files = collect_rule_files(&dir, &LOAD_LIMITS).expect("collects");
        let expected = vec![
            dir.join("a.yar"),
            dir.join("nested").join("deep").join("b.yar"),
            dir.join("nested").join("m.yara"),
            dir.join("z.yar"),
        ];
        assert_eq!(files, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
