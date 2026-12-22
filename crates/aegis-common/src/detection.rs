//! Detection vocabulary shared by the scanner, detectors and the CLI.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// A SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Number of bytes in a SHA-256 digest.
    pub const LENGTH: usize = 32;

    /// Wrap raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LENGTH]) -> Self {
        Self(bytes)
    }

    /// Raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    #[must_use]
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(Self::LENGTH * 2);
        for byte in self.0 {
            use fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({self})")
    }
}

/// Error returned when parsing a hexadecimal SHA-256 digest.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DigestParseError {
    /// The input is not exactly 64 hexadecimal characters.
    #[error("a SHA-256 digest must be 64 hexadecimal characters, got {0}")]
    InvalidLength(usize),
    /// The input contains a non-hexadecimal character.
    #[error("invalid hexadecimal character in SHA-256 digest")]
    InvalidHex,
}

impl FromStr for Sha256Digest {
    type Err = DigestParseError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if input.len() != Self::LENGTH * 2 {
            return Err(DigestParseError::InvalidLength(input.len()));
        }
        let mut bytes = [0u8; Self::LENGTH];
        for (index, chunk) in input.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = (chunk[0] as char)
                .to_digit(16)
                .ok_or(DigestParseError::InvalidHex)?;
            let low = (chunk[1] as char)
                .to_digit(16)
                .ok_or(DigestParseError::InvalidHex)?;
            bytes[index] =
                u8::try_from((high << 4) | low).map_err(|_| DigestParseError::InvalidHex)?;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(deserializer)?;
        hex.parse().map_err(serde::de::Error::custom)
    }
}

/// How serious a detection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational only.
    Info,
    /// Low risk.
    Low,
    /// Medium risk.
    Medium,
    /// High risk.
    High,
    /// Critical risk.
    Critical,
}

impl Severity {
    /// Numeric representation stored in the signature database.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    /// Parse the numeric representation stored in the signature database.
    ///
    /// # Errors
    /// Returns `None` for values outside `0..=4`.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Info),
            1 => Some(Self::Low),
            2 => Some(Self::Medium),
            3 => Some(Self::High),
            4 => Some(Self::Critical),
            _ => None,
        }
    }
}

/// How certain a detector is about a detection, in percent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Confidence(u8);

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Ok(Self::new(value))
    }
}

impl Confidence {
    /// Highest allowed value.
    pub const MAX: u8 = 100;

    /// Create a confidence, clamping values above 100.
    #[must_use]
    pub const fn new(value: u8) -> Self {
        Self(if value > Self::MAX { Self::MAX } else { value })
    }

    /// The percentage value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Which kind of detector produced a detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectionSource {
    /// A hash from the native signature database.
    Hash,
    /// A YARA rule.
    Yara,
    /// A static heuristic.
    Heuristic,
}

/// A single detection for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    /// Stable identifier of the rule or signature.
    pub rule_id: String,
    /// Human-readable name.
    pub name: String,
    /// How serious the finding is.
    pub severity: Severity,
    /// How certain the detector is.
    pub confidence: Confidence,
    /// Which detector produced it.
    pub source: DetectionSource,
    /// Short explanation.
    pub description: String,
}

/// Overall classification of one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Fully analyzed, nothing found.
    Clean,
    /// Findings that are not conclusive.
    Suspicious,
    /// Confirmed malicious finding.
    Malicious,
    /// Not fully analyzed, so no clean verdict can be given.
    Unknown,
}

/// How completely one file was analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    /// Every applicable detector ran on the whole file.
    Complete,
    /// At least one detector errored or was skipped, others ran.
    Partial,
    /// Nothing was analyzed (too large, unreadable, non-regular, excluded).
    Skipped,
}

/// Result for one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReport {
    /// Path that was scanned.
    pub path: PathBuf,
    /// Digest, when the file could be read.
    pub sha256: Option<Sha256Digest>,
    /// File size in bytes, when known.
    pub size: Option<u64>,
    /// How completely the file was analyzed.
    pub status: ScanStatus,
    /// Overall classification.
    pub verdict: Verdict,
    /// All detections, from every detector.
    pub detections: Vec<Detection>,
    /// Non-detection problems (read errors, skipped detectors, ...).
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn digest_hex_round_trips() {
        let digest: Sha256Digest = HEX.parse().expect("valid digest");
        assert_eq!(digest.to_hex(), HEX);
        assert_eq!(digest.to_string(), HEX);
    }

    #[test]
    fn digest_rejects_bad_input() {
        assert_eq!(
            "abc".parse::<Sha256Digest>(),
            Err(DigestParseError::InvalidLength(3))
        );
        let bad = "z".repeat(64);
        assert_eq!(
            bad.parse::<Sha256Digest>(),
            Err(DigestParseError::InvalidHex)
        );
    }

    #[test]
    fn digest_serde_round_trips_as_hex() {
        let digest: Sha256Digest = HEX.parse().expect("valid digest");
        let json = serde_json::to_string(&digest).expect("serialize");
        assert_eq!(json, format!("\"{HEX}\""));
        let parsed: Sha256Digest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, digest);
    }

    #[test]
    fn confidence_is_clamped() {
        assert_eq!(Confidence::new(42).get(), 42);
        assert_eq!(Confidence::new(255).get(), Confidence::MAX);
    }

    #[test]
    fn confidence_deserialization_is_clamped() {
        let parsed: Confidence = serde_json::from_str("255").expect("deserialize confidence");
        assert_eq!(parsed.get(), Confidence::MAX);
    }

    #[test]
    fn severity_numeric_round_trips() {
        for severity in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(Severity::from_u8(severity.as_u8()), Some(severity));
        }
        assert_eq!(Severity::from_u8(5), None);
    }
}
