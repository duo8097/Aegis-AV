//! Detector contract and detection aggregation.
//!
//! The engine runs every registered detector and combines their findings into
//! one [`EngineOutcome`]. Aggregation is deliberately conservative: a failing
//! detector makes the scan partial, and a file that was not fully analyzed is
//! never reported as clean.

use std::path::Path;

use aegis_common::{Detection, DetectionSource, ScanStatus, Severity, Sha256Digest, Verdict};

/// Confidence (in percent) a non-heuristic detection needs to be reported as
/// malicious.
const MALICIOUS_MIN_CONFIDENCE: u8 = 70;

/// Input handed to every detector.
#[derive(Debug)]
pub struct ScanInput<'a> {
    /// Path being scanned.
    pub path: &'a Path,
    /// Bounded file contents.
    pub data: &'a [u8],
    /// Digest of the whole file.
    pub sha256: Sha256Digest,
}

/// Errors reported by a detector.
#[derive(Debug, thiserror::Error)]
pub enum DetectionError {
    /// The detector could not complete.
    #[error("detector failed: {0}")]
    Detector(String),
}

/// A single detection backend.
pub trait Detector: Send + Sync {
    /// Stable detector name used in reports.
    fn name(&self) -> &'static str;

    /// Whether the detector needs the file contents.
    ///
    /// Detectors that only need the digest (hash lookups) return `false` so
    /// they still run when a file is too large to materialize in memory.
    fn requires_data(&self) -> bool {
        true
    }

    /// Run the detector on one file.
    ///
    /// # Errors
    /// Returns [`DetectionError`] when the detector cannot complete. The
    /// engine records the error and marks the file partial.
    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError>;
}

/// Aggregated result of running all detectors on one file.
///
/// Detectors that truncate their results must append a marker [`Detection`]
/// whose `rule_id` ends with `:match-limit`; the engine then treats the file as
/// partially analyzed instead of complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineOutcome {
    /// All detections, from every detector.
    pub detections: Vec<Detection>,
    /// How completely the file was analyzed.
    pub status: ScanStatus,
    /// Overall classification.
    pub verdict: Verdict,
    /// Detector errors and skipped-analysis reasons.
    pub errors: Vec<String>,
}

impl EngineOutcome {
    /// Whether a digest-only re-check ([`DetectionEngine::scan_digest`])
    /// failed structurally instead of merely skipping the content detectors.
    ///
    /// The expected skips ("file exceeds max_analysis_size") are not
    /// failures: they are the reason `scan_digest` exists. A detector error,
    /// a panic, match-limit truncation or an engine with no digest-capable
    /// detectors means the hash re-check did not actually happen, so a caller
    /// must not treat the outcome as "checked, nothing found".
    #[must_use]
    pub fn digest_recheck_failed(&self) -> bool {
        self.errors
            .iter()
            .any(|error| !error.contains("max_analysis_size"))
    }
}

/// Runs registered detectors and combines their findings.
#[derive(Default)]
pub struct DetectionEngine {
    detectors: Vec<Box<dyn Detector>>,
}

impl DetectionEngine {
    /// Create an empty engine.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a detector.
    pub fn register(&mut self, detector: Box<dyn Detector>) {
        self.detectors.push(detector);
    }

    /// Run all detectors on one file.
    ///
    /// Infallible by design: a failing or panicking detector must never abort
    /// the others, and an unanalyzed file must never be reported as clean.
    #[must_use]
    pub fn scan(&self, input: &ScanInput<'_>) -> EngineOutcome {
        self.run_detectors(input, false)
    }

    /// Run only detectors that do not need the file contents.
    ///
    /// Used when a file exceeds `max_analysis_size`: digest-based detectors
    /// still run, content detectors are skipped, and the outcome is always at
    /// least `Partial` (a file whose contents were not analyzed is never
    /// `Complete`).
    #[must_use]
    pub fn scan_digest(&self, path: &Path, sha256: Sha256Digest) -> EngineOutcome {
        let input = ScanInput {
            path,
            data: &[],
            sha256,
        };
        let mut outcome = self.run_detectors(&input, true);
        outcome.status = ScanStatus::Partial;
        if !outcome
            .errors
            .iter()
            .any(|error| error.contains("max_analysis_size"))
        {
            outcome
                .errors
                .push("file exceeds max_analysis_size: content detectors skipped".to_owned());
        }
        outcome.verdict = verdict_for(&outcome.detections, outcome.status);
        outcome
    }

    /// Run detectors, isolating failures and panics.
    ///
    /// When `digest_only` is set, detectors that require the file contents are
    /// skipped and marked as such.
    fn run_detectors(&self, input: &ScanInput<'_>, digest_only: bool) -> EngineOutcome {
        let mut detections = Vec::new();
        let mut errors = Vec::new();
        let mut status = ScanStatus::Complete;
        let mut ran = 0usize;

        for detector in &self.detectors {
            if digest_only && detector.requires_data() {
                status = ScanStatus::Partial;
                errors.push(format!(
                    "{}: skipped, file exceeds max_analysis_size",
                    detector.name()
                ));
                continue;
            }

            ran += 1;
            // A detector is untrusted code from the engine's point of view: a
            // panic must not discard the detections of the others.
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| detector.detect(input)));
            match result {
                Ok(Ok(found)) => {
                    if found
                        .iter()
                        .any(|detection| detection.rule_id.ends_with(":match-limit"))
                    {
                        status = ScanStatus::Partial;
                        errors.push(format!(
                            "{}: results truncated by the match limit",
                            detector.name()
                        ));
                    }
                    detections.extend(found);
                }
                Ok(Err(error)) => {
                    status = ScanStatus::Partial;
                    errors.push(format!("{}: {error}", detector.name()));
                }
                Err(_) => {
                    status = ScanStatus::Partial;
                    errors.push(format!("{}: detector panicked", detector.name()));
                }
            }
        }

        // An engine that analyzed nothing must not claim Complete.
        if ran == 0 {
            status = ScanStatus::Partial;
            errors.push("no detectors ran".to_owned());
        }

        let verdict = verdict_for(&detections, status);
        EngineOutcome {
            detections,
            status,
            verdict,
            errors,
        }
    }
}

/// Classify aggregated detections for one file.
///
/// `Malicious` requires at least one non-heuristic detection (hash or YARA) at
/// `High` severity or above with at least 70% confidence. Heuristics can raise
/// a result to `Suspicious` at most, and an incomplete scan never yields
/// `Clean`.
#[must_use]
pub fn verdict_for(detections: &[Detection], status: ScanStatus) -> Verdict {
    let mut malicious = false;
    let mut suspicious = false;

    for detection in detections {
        let conclusive_source = !matches!(detection.source, DetectionSource::Heuristic);
        let severe = detection.severity >= Severity::High;
        let confident = detection.confidence.get() >= MALICIOUS_MIN_CONFIDENCE;

        if conclusive_source && severe {
            if confident {
                malicious = true;
            } else {
                // Malicious-eligible finding below the confidence bar.
                suspicious = true;
            }
        } else if detection.severity >= Severity::Medium {
            suspicious = true;
        }
    }

    let verdict = if malicious {
        Verdict::Malicious
    } else if suspicious {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    if verdict == Verdict::Clean && status != ScanStatus::Complete {
        Verdict::Unknown
    } else {
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::Confidence;
    use proptest::prelude::*;

    struct MockDetector {
        name: &'static str,
        detections: Vec<Detection>,
        failure: Option<String>,
        panics: bool,
        requires_data: bool,
    }

    impl MockDetector {
        fn returning(name: &'static str, detections: Vec<Detection>) -> Self {
            Self {
                name,
                detections,
                failure: None,
                panics: false,
                requires_data: true,
            }
        }

        fn digest_only(name: &'static str, detections: Vec<Detection>) -> Self {
            Self {
                requires_data: false,
                ..Self::returning(name, detections)
            }
        }

        fn failing(name: &'static str, message: &str) -> Self {
            Self {
                failure: Some(message.to_owned()),
                ..Self::returning(name, Vec::new())
            }
        }

        fn panicking(name: &'static str) -> Self {
            Self {
                panics: true,
                ..Self::returning(name, Vec::new())
            }
        }
    }

    impl Detector for MockDetector {
        fn name(&self) -> &'static str {
            self.name
        }

        fn requires_data(&self) -> bool {
            self.requires_data
        }

        fn detect(&self, _input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError> {
            if self.panics {
                panic!("mock detector panic");
            }
            match &self.failure {
                Some(message) => Err(DetectionError::Detector(message.clone())),
                None => Ok(self.detections.clone()),
            }
        }
    }

    fn input() -> ScanInput<'static> {
        ScanInput {
            path: Path::new("test.bin"),
            data: b"",
            sha256: Sha256Digest::from_bytes([0u8; 32]),
        }
    }

    fn detection(source: DetectionSource, severity: Severity, confidence: u8) -> Detection {
        Detection {
            rule_id: "test-rule".to_owned(),
            name: "Test detection".to_owned(),
            severity,
            confidence: Confidence::new(confidence),
            source,
            description: "detection used by engine tests".to_owned(),
        }
    }

    fn engine(detectors: Vec<MockDetector>) -> DetectionEngine {
        let mut engine = DetectionEngine::new();
        for detector in detectors {
            engine.register(Box::new(detector));
        }
        engine
    }

    #[test]
    fn clean_complete_scan_is_clean() {
        let outcome = engine(vec![MockDetector::returning("empty", Vec::new())]).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Complete);
        assert_eq!(outcome.verdict, Verdict::Clean);
        assert!(outcome.detections.is_empty());
        assert!(outcome.errors.is_empty());
    }

    #[test]
    fn high_confidence_hash_is_malicious() {
        let hash = detection(DetectionSource::Hash, Severity::High, 70);
        let outcome = engine(vec![MockDetector::returning("hash", vec![hash])]).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Complete);
        assert_eq!(outcome.verdict, Verdict::Malicious);
    }

    #[test]
    fn heuristic_only_critical_is_suspicious() {
        let heuristic = detection(DetectionSource::Heuristic, Severity::Critical, 100);
        let outcome =
            engine(vec![MockDetector::returning("heuristic", vec![heuristic])]).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Complete);
        assert_eq!(outcome.verdict, Verdict::Suspicious);
    }

    #[test]
    fn detector_error_is_partial_and_unknown() {
        let outcome = engine(vec![MockDetector::failing("broken", "boom")]).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Partial);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert_eq!(outcome.errors.len(), 1);
        assert!(outcome.errors[0].contains("broken"));
        assert!(outcome.errors[0].contains("boom"));
    }

    #[test]
    fn partial_scan_with_medium_detection_is_suspicious() {
        let medium = detection(DetectionSource::Hash, Severity::Medium, 90);
        let outcome = engine(vec![
            MockDetector::failing("broken", "boom"),
            MockDetector::returning("hash", vec![medium]),
        ])
        .scan(&input());

        assert_eq!(outcome.status, ScanStatus::Partial);
        assert_eq!(outcome.verdict, Verdict::Suspicious);
        assert_eq!(outcome.detections.len(), 1);
    }

    #[test]
    fn no_detectors_is_partial_and_unknown() {
        let outcome = engine(Vec::new()).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Partial);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert_eq!(outcome.errors.len(), 1);
    }

    #[test]
    fn digest_only_scan_runs_hash_detectors_and_stays_partial() {
        let hash = detection(DetectionSource::Hash, Severity::High, 90);
        let outcome = engine(vec![MockDetector::digest_only("hash", vec![hash])])
            .scan_digest(Path::new("big.bin"), Sha256Digest::from_bytes([0u8; 32]));

        assert_eq!(outcome.status, ScanStatus::Partial);
        assert_eq!(outcome.verdict, Verdict::Malicious);
        assert_eq!(outcome.detections.len(), 1);
    }

    #[test]
    fn digest_only_scan_skips_content_detectors() {
        let outcome = engine(vec![MockDetector::returning("yara", Vec::new())])
            .scan_digest(Path::new("big.bin"), Sha256Digest::from_bytes([0u8; 32]));

        assert_eq!(outcome.status, ScanStatus::Partial);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(outcome
            .errors
            .iter()
            .any(|error| error.contains("max_analysis_size")));
    }

    #[test]
    fn digest_recheck_failure_separates_skips_from_real_errors() {
        let digest = |detectors| {
            engine(detectors).scan_digest(Path::new("big.bin"), Sha256Digest::from_bytes([0u8; 32]))
        };

        // The expected content-detector skips are not failures: a healthy
        // digest re-check looks exactly like this.
        let healthy = digest(vec![MockDetector::digest_only("hash", Vec::new())]);
        assert!(
            !healthy.digest_recheck_failed(),
            "skips are not failures: {:?}",
            healthy.errors
        );

        // A detector error, a panic and an engine without digest-capable
        // detectors all mean the re-check did not happen and must not be
        // mistaken for "checked, nothing found".
        let digest_failing = MockDetector {
            failure: Some("database is locked".to_owned()),
            requires_data: false,
            ..MockDetector::returning("hash", Vec::new())
        };
        let failing = digest(vec![digest_failing]);
        assert!(failing.digest_recheck_failed(), "{:?}", failing.errors);

        let digest_panicking = MockDetector {
            panics: true,
            requires_data: false,
            ..MockDetector::returning("hash", Vec::new())
        };
        let panicking = digest(vec![digest_panicking]);
        assert!(panicking.digest_recheck_failed(), "{:?}", panicking.errors);

        let empty = digest(Vec::new());
        assert!(empty.digest_recheck_failed(), "{:?}", empty.errors);
    }

    #[test]
    fn panicking_detector_keeps_other_detections() {
        let hash = detection(DetectionSource::Hash, Severity::High, 90);
        let outcome = engine(vec![
            MockDetector::returning("hash", vec![hash]),
            MockDetector::panicking("boom"),
        ])
        .scan(&input());

        assert_eq!(outcome.status, ScanStatus::Partial);
        assert_eq!(outcome.verdict, Verdict::Malicious);
        assert_eq!(outcome.detections.len(), 1);
        assert!(outcome
            .errors
            .iter()
            .any(|error| error.contains("panicked")));
    }

    #[test]
    fn truncation_marker_makes_the_scan_partial() {
        let marker = Detection {
            rule_id: "yara:match-limit".to_owned(),
            name: "match limit reached".to_owned(),
            severity: Severity::Info,
            confidence: Confidence::new(0),
            source: DetectionSource::Yara,
            description: "some matches were omitted".to_owned(),
        };
        let outcome = engine(vec![MockDetector::returning("yara", vec![marker])]).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Partial);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(outcome
            .errors
            .iter()
            .any(|error| error.contains("truncated")));
    }

    #[test]
    fn yara_high_with_low_confidence_is_suspicious() {
        let yara = detection(DetectionSource::Yara, Severity::High, 69);
        let outcome = engine(vec![MockDetector::returning("yara", vec![yara])]).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Complete);
        assert_eq!(outcome.verdict, Verdict::Suspicious);
    }

    #[test]
    fn low_severity_detection_stays_clean() {
        let low = detection(DetectionSource::Yara, Severity::Low, 100);
        let outcome = engine(vec![MockDetector::returning("yara", vec![low])]).scan(&input());

        assert_eq!(outcome.status, ScanStatus::Complete);
        assert_eq!(outcome.verdict, Verdict::Clean);
    }

    fn arb_source() -> impl Strategy<Value = DetectionSource> {
        prop_oneof![
            Just(DetectionSource::Hash),
            Just(DetectionSource::Yara),
            Just(DetectionSource::Heuristic),
        ]
    }

    fn arb_detection() -> impl Strategy<Value = Detection> {
        (arb_source(), 0u8..=4, 0u8..=100).prop_map(|(source, severity, confidence)| {
            detection(
                source,
                Severity::from_u8(severity).unwrap_or(Severity::Info),
                confidence,
            )
        })
    }

    proptest! {
        #[test]
        fn heuristic_only_results_are_never_malicious(
            findings in prop::collection::vec((0u8..=4, 0u8..=100), 0..10),
        ) {
            let detections: Vec<Detection> = findings
                .into_iter()
                .map(|(severity, confidence)| {
                    detection(
                        DetectionSource::Heuristic,
                        Severity::from_u8(severity).unwrap_or(Severity::Info),
                        confidence,
                    )
                })
                .collect();

            prop_assert_ne!(verdict_for(&detections, ScanStatus::Complete), Verdict::Malicious);
        }

        #[test]
        fn incomplete_scan_is_never_clean(
            detections in prop::collection::vec(arb_detection(), 0..10),
            status in prop_oneof![Just(ScanStatus::Partial), Just(ScanStatus::Skipped)],
        ) {
            prop_assert_ne!(verdict_for(&detections, status), Verdict::Clean);
        }
    }
}
