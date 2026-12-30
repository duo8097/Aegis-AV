//! The type-enforced gate into quarantine storage.
//!
//! [`QuarantineCandidate`] is the only value the store accepts. Its fields are
//! private to this module and [`QuarantineCandidate::try_new`] is its only
//! constructor, so no other module (not even a sibling inside this crate) can
//! fabricate one.
//!
//! A candidate requires **all** of:
//!
//! - `report.status == ScanStatus::Complete` (a `Partial` or `Skipped` scan is
//!   never quarantined, even if it carries a malicious verdict),
//! - `report.verdict == Verdict::Malicious`,
//! - at least one `Hash` or `Yara` detection with severity >= `High` and
//!   confidence >= 70 (heuristics never qualify),
//! - a SHA-256 digest to bind the candidate to the scanned content.

use std::path::{Path, PathBuf};

use aegis_common::{
    Detection, DetectionSource, FileReport, ScanStatus, Severity, Sha256Digest, Verdict,
};

use crate::QuarantineError;

/// Minimum severity for a detection to justify quarantine.
pub const QUARANTINE_MIN_SEVERITY: Severity = Severity::High;
/// Minimum confidence for a detection to justify quarantine.
pub const QUARANTINE_MIN_CONFIDENCE: u8 = 70;

/// A file approved for quarantine.
///
/// The only constructor validates the report, so `Partial`/`Skipped` scans,
/// `Suspicious`, `Unknown`, `Clean` and heuristic-only results can never reach
/// the storage layer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuarantineCandidate {
    original_path: PathBuf,
    sha256: Sha256Digest,
    detections: Vec<Detection>,
}

impl QuarantineCandidate {
    /// Validate a file report and build a candidate.
    ///
    /// Eligible only when the scan is [`ScanStatus::Complete`], the verdict is
    /// [`Verdict::Malicious`], the report carries a SHA-256 digest, and at
    /// least one `Hash` or `Yara` detection has severity >=
    /// [`QUARANTINE_MIN_SEVERITY`] and confidence >=
    /// [`QUARANTINE_MIN_CONFIDENCE`]. Heuristic detections never qualify.
    ///
    /// # Errors
    /// Returns [`QuarantineError::NotEligible`] otherwise.
    pub fn try_new(report: &FileReport) -> Result<Self, QuarantineError> {
        if report.status != ScanStatus::Complete {
            return Err(QuarantineError::NotEligible(format!(
                "scan status is {:?}, not Complete",
                report.status
            )));
        }
        if report.verdict != Verdict::Malicious {
            return Err(QuarantineError::NotEligible(format!(
                "verdict is {:?}, not malicious",
                report.verdict
            )));
        }

        let trusted = report.detections.iter().any(|detection| {
            matches!(
                detection.source,
                DetectionSource::Hash | DetectionSource::Yara
            ) && detection.severity >= QUARANTINE_MIN_SEVERITY
                && detection.confidence.get() >= QUARANTINE_MIN_CONFIDENCE
        });
        if !trusted {
            return Err(QuarantineError::NotEligible(
                "no Hash or YARA detection with severity >= High and confidence >= 70".to_owned(),
            ));
        }

        let sha256 = report.sha256.ok_or_else(|| {
            QuarantineError::NotEligible("the file has no SHA-256 digest".to_owned())
        })?;

        Ok(Self {
            original_path: report.path.clone(),
            sha256,
            detections: report.detections.clone(),
        })
    }

    /// Path the file was read from.
    #[must_use]
    pub fn original_path(&self) -> &Path {
        &self.original_path
    }

    /// SHA-256 of the content that was detected.
    #[must_use]
    pub fn sha256(&self) -> Sha256Digest {
        self.sha256
    }

    /// Detections that justified quarantine.
    #[must_use]
    pub fn detections(&self) -> &[Detection] {
        &self.detections
    }
}

#[cfg(test)]
mod tests {
    use aegis_common::Confidence;
    use proptest::prelude::*;

    use super::*;

    fn detection(source: DetectionSource, severity: Severity, confidence: u8) -> Detection {
        Detection {
            rule_id: "test".to_owned(),
            name: "test".to_owned(),
            severity,
            confidence: Confidence::new(confidence),
            source,
            description: "test".to_owned(),
        }
    }

    fn report(
        status: ScanStatus,
        verdict: Verdict,
        detections: Vec<Detection>,
        sha256: Option<Sha256Digest>,
    ) -> FileReport {
        FileReport {
            path: PathBuf::from(r"C:\Users\public\sample.bin"),
            sha256,
            size: Some(10),
            status,
            verdict,
            detections,
            errors: Vec::new(),
        }
    }

    fn eligible_reasons(report: &FileReport) -> bool {
        report.status == ScanStatus::Complete
            && report.verdict == Verdict::Malicious
            && report.sha256.is_some()
            && report.detections.iter().any(|detection| {
                matches!(
                    detection.source,
                    DetectionSource::Hash | DetectionSource::Yara
                ) && detection.severity >= QUARANTINE_MIN_SEVERITY
                    && detection.confidence.get() >= QUARANTINE_MIN_CONFIDENCE
            })
    }

    #[test]
    fn partial_and_skipped_malicious_reports_are_rejected() {
        let sha = Some(Sha256Digest::from_bytes([7u8; 32]));
        for status in [ScanStatus::Partial, ScanStatus::Skipped] {
            for detection in [
                detection(DetectionSource::Hash, Severity::High, 90),
                detection(DetectionSource::Hash, Severity::Critical, 100),
                detection(DetectionSource::Yara, Severity::High, 70),
                detection(DetectionSource::Yara, Severity::Critical, 100),
            ] {
                let error = QuarantineCandidate::try_new(&report(
                    status,
                    Verdict::Malicious,
                    vec![detection],
                    sha,
                ))
                .expect_err("an incomplete malicious report must never be quarantinable");
                assert!(
                    matches!(error, QuarantineError::NotEligible(_)),
                    "unexpected error: {error}"
                );
                assert!(
                    error.to_string().contains("Complete"),
                    "the error should explain the status requirement: {error}"
                );
            }
        }
    }

    #[test]
    fn complete_malicious_hash_or_yara_report_is_accepted() {
        let sha = Some(Sha256Digest::from_bytes([7u8; 32]));
        for detection in [
            detection(DetectionSource::Hash, Severity::High, 70),
            detection(DetectionSource::Hash, Severity::Critical, 100),
            detection(DetectionSource::Yara, Severity::High, 70),
            detection(DetectionSource::Yara, Severity::Critical, 100),
        ] {
            let candidate = QuarantineCandidate::try_new(&report(
                ScanStatus::Complete,
                Verdict::Malicious,
                vec![detection],
                sha,
            ))
            .expect("a complete, malicious, eligible report is accepted");
            assert_eq!(candidate.sha256(), Sha256Digest::from_bytes([7u8; 32]));
        }
    }

    fn arb_status() -> impl Strategy<Value = ScanStatus> {
        prop_oneof![
            Just(ScanStatus::Complete),
            Just(ScanStatus::Partial),
            Just(ScanStatus::Skipped),
        ]
    }

    fn arb_verdict() -> impl Strategy<Value = Verdict> {
        prop_oneof![
            Just(Verdict::Clean),
            Just(Verdict::Suspicious),
            Just(Verdict::Malicious),
            Just(Verdict::Unknown),
        ]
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

    fn arb_report() -> impl Strategy<Value = FileReport> {
        (
            arb_status(),
            arb_verdict(),
            prop::collection::vec(arb_detection(), 0..8),
            prop::option::of(any::<[u8; 32]>()),
        )
            .prop_map(|(status, verdict, detections, sha)| {
                report(
                    status,
                    verdict,
                    detections,
                    sha.map(Sha256Digest::from_bytes),
                )
            })
    }

    proptest! {
        #[test]
        fn a_candidate_exists_exactly_for_complete_malicious_eligible_reports(
            report in arb_report(),
        ) {
            let result = QuarantineCandidate::try_new(&report);
            prop_assert_eq!(result.is_ok(), eligible_reasons(&report));
            if let Ok(candidate) = result {
                prop_assert_eq!(report.status, ScanStatus::Complete);
                prop_assert_eq!(report.verdict, Verdict::Malicious);
                prop_assert_eq!(candidate.sha256(), report.sha256.expect("digest is required"));
            }
        }

        #[test]
        fn incomplete_reports_never_build_a_candidate(
            report in arb_report().prop_filter("only incomplete reports", |report| {
                report.status != ScanStatus::Complete
            }),
        ) {
            prop_assert!(QuarantineCandidate::try_new(&report).is_err());
        }

        #[test]
        fn non_malicious_or_heuristic_only_reports_never_build_a_candidate(
            mut report in arb_report(),
        ) {
            report.status = ScanStatus::Complete;
            let only_heuristics = report
                .detections
                .iter()
                .all(|detection| detection.source == DetectionSource::Heuristic);
            if only_heuristics {
                prop_assert!(QuarantineCandidate::try_new(&report).is_err());
            }
            if report.verdict != Verdict::Malicious {
                prop_assert!(QuarantineCandidate::try_new(&report).is_err());
            }
        }
    }
}
