//! Bounded PE metadata extraction and static heuristics.
//!
//! The PE workstream owns this module; Phase 0 fixes the interface. All input
//! is untrusted: no panics, no unbounded allocation, checked arithmetic only.

use aegis_common::Severity;
use thiserror::Error;

/// Summary of one PE section.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SectionInfo {
    /// Section name (bounded, lossy UTF-8).
    pub name: String,
    /// Virtual size in bytes.
    pub virtual_size: u32,
    /// Raw size in bytes.
    pub raw_size: u32,
    /// Section characteristics flags.
    pub characteristics: u32,
    /// Shannon entropy of the raw data, in bits per byte.
    pub entropy: f32,
}

/// Metadata extracted from a PE file.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PeInfo {
    /// COFF machine type.
    pub machine: u16,
    /// Windows subsystem.
    pub subsystem: u16,
    /// COFF timestamp.
    pub timestamp: u32,
    /// Entry point RVA.
    pub entry_point: u32,
    /// Preferred image base.
    pub image_base: u64,
    /// Parsed sections.
    pub sections: Vec<SectionInfo>,
    /// Number of imported functions.
    pub import_count: usize,
    /// Number of exported functions.
    pub export_count: usize,
    /// Whether an Authenticode certificate is present.
    pub has_authenticode: bool,
    /// Size of data appended after the last section.
    pub overlay_size: u64,
}

/// Error from PE parsing or heuristic analysis.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PeError {
    /// The input is not a PE file.
    #[error("not a PE file: {0}")]
    NotPe(String),
    /// The input claims to be a PE file but is malformed.
    #[error("malformed PE file: {0}")]
    Malformed(String),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Parse PE metadata from `data` (untrusted input).
///
/// # Errors
/// Returns [`PeError`] for non-PE or malformed input.
pub fn parse(data: &[u8]) -> Result<PeInfo, PeError> {
    let _ = data;
    Err(PeError::NotImplemented("PE parser workstream"))
}

/// One heuristic finding derived from PE metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeuristicHit {
    /// Stable rule identifier.
    pub rule_id: &'static str,
    /// Human-readable name.
    pub name: &'static str,
    /// How serious the finding is.
    pub severity: Severity,
    /// Confidence in percent (0-100).
    pub confidence: u8,
    /// Short explanation.
    pub description: String,
}

/// Run static heuristics over `data` (untrusted input).
///
/// # Errors
/// Returns [`PeError`] if the input cannot be parsed.
pub fn analyze(data: &[u8]) -> Result<Vec<HeuristicHit>, PeError> {
    let info = parse(data)?;
    let _ = info;
    Ok(Vec::new())
}
