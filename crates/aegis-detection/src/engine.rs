//! Detector contract and detection aggregation.
//!
//! Phase 0 fixes the interface; the aggregation workstream implements the
//! engine. Until then `scan` is deliberately conservative: it never reports a
//! file as clean.

use std::path::Path;

use aegis_common::{Detection, ScanStatus, Sha256Digest, Verdict};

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

    /// Run the detector on one file.
    ///
    /// # Errors
    /// Returns [`DetectionError`] when the detector cannot complete. The
    /// engine records the error and marks the file partial.
    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError>;
}

/// Aggregated result of running all detectors on one file.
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
    /// Infallible by design: a failing detector must never abort the others,
    /// and an unanalyzed file must never be reported as clean.
    #[must_use]
    pub fn scan(&self, input: &ScanInput<'_>) -> EngineOutcome {
        let _ = input;
        EngineOutcome {
            detections: Vec::new(),
            status: ScanStatus::Partial,
            verdict: Verdict::Unknown,
            errors: vec!["detection engine is not implemented yet".to_owned()],
        }
    }
}
