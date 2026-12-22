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

/// Severity assumed when a rule carries no usable `severity` metadata.
const DEFAULT_SEVERITY: Severity = Severity::Medium;
/// Confidence assumed when a rule carries no usable `confidence` metadata.
const DEFAULT_CONFIDENCE: u8 = 60;

/// Resource limits for rule compilation and scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraLimits {
    /// Maximum time spent scanning one file.
    pub timeout: Duration,
    /// Maximum number of matches kept per file.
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
        let files = collect_rule_files(dir)?;
        let mut compiler = yara_x::Compiler::new();
        let mut total = 0_u64;

        for file in files {
            let remaining = MAX_TOTAL_RULE_BYTES
                .checked_sub(total)
                .ok_or_else(|| YaraError::Yara("rule set size limit exceeded".to_owned()))?;
            let bytes = read_rule_file(&file, remaining)?;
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
        if self.limits.max_matches > 0 {
            scanner.max_matches_per_pattern(self.limits.max_matches);
        }

        let results = scanner.scan(data).map_err(|err| match err {
            yara_x::ScanError::Timeout => YaraError::Yara("scan timed out".to_owned()),
            other => YaraError::Yara(other.to_string()),
        })?;

        let mut detections = Vec::new();
        for rule in results.matching_rules().take(self.limits.max_matches) {
            detections.push(detection_from_rule(&rule));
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
    compiler
        .add_source(source)
        .map_err(|err| YaraError::Yara(err.to_string()))?;
    Ok(compiler.build())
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
fn collect_rule_files(dir: &Path) -> Result<Vec<PathBuf>, YaraError> {
    let mut files = Vec::new();
    let mut pending = vec![(dir.to_path_buf(), 0_usize)];

    while let Some((current, depth)) = pending.pop() {
        if depth > MAX_RULE_DEPTH {
            return Err(YaraError::Yara(format!(
                "rule directory nesting exceeds {MAX_RULE_DEPTH} levels"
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

        if files.len() > MAX_RULE_FILES {
            return Err(YaraError::Yara(format!(
                "more than {MAX_RULE_FILES} rule files"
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
/// of the total budget) or [`MAX_RULE_FILE_BYTES`].
fn read_rule_file(path: &Path, remaining: u64) -> Result<Vec<u8>, YaraError> {
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(YaraError::Yara(format!(
            "rule path is not a regular file: {}",
            path.display()
        )));
    }

    let allowed = metadata.len().min(remaining).min(MAX_RULE_FILE_BYTES);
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
    use std::path::Path;
    use std::time::Duration;

    use aegis_common::{Confidence, DetectionSource, Severity, Sha256Digest};

    use super::{compile_rules, YaraDetector, YaraLimits, MAX_INLINE_RULE_BYTES};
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
    fn match_cap_limits_detections() {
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
        assert_eq!(detections.len(), 2);
    }
}
