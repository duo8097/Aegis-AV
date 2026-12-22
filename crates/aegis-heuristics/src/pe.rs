//! Bounded PE metadata extraction and static heuristics.
//!
//! The PE workstream owns this module; Phase 0 fixes the interface. All input
//! is untrusted: no panics, no unbounded allocation, checked arithmetic only.
//!
//! Structure parsing is delegated to [`object`]'s memory-safe read API. This
//! layer only extracts metadata, enforces fixed caps and computes derived
//! values (entropy, overlay size, heuristic hits). It never trusts a size
//! field from the file before it has been checked against the remaining
//! input buffer.

use aegis_common::Severity;
use object::read::pe::{
    ImageNtHeaders, ImageOptionalHeader, PeFile, ResourceDirectory, ResourceDirectoryEntryData,
    ResourceDirectoryTable,
};
use object::read::{Object, ObjectSection};
use object::{pe, FileKind, LittleEndian as LE};
use thiserror::Error;

/// Maximum number of section headers kept in [`PeInfo::sections`].
pub const MAX_SECTIONS: usize = 96;

/// Maximum number of imported functions counted.
pub const MAX_IMPORTS: usize = 4096;

/// Maximum number of exported functions counted.
pub const MAX_EXPORTS: usize = 4096;

/// Maximum number of bytes kept from any name.
pub const MAX_NAME_LEN: usize = 256;

/// Maximum resource directory nesting expanded by the bounded walk.
pub const MAX_RESOURCE_DEPTH: u32 = 8;

/// Maximum number of resource directory entries inspected in one file.
const MAX_RESOURCE_ENTRIES: usize = 4096;

/// Maximum bytes sampled for entropy from one section.
pub const MAX_ENTROPY_SAMPLE_PER_SECTION: usize = 1024 * 1024;

/// Maximum bytes sampled for entropy across all sections of one file.
pub const MAX_ENTROPY_SAMPLE_TOTAL: usize = 16 * 1024 * 1024;

/// A section at or above this entropy is treated as packed/encrypted.
const HIGH_ENTROPY_THRESHOLD: f32 = 7.2;

/// Minimum declared raw size before the high-entropy heuristic applies.
const HIGH_ENTROPY_MIN_SIZE: u32 = 1024;

/// Overlay size that triggers the large-overlay heuristic.
const LARGE_OVERLAY_THRESHOLD: u64 = 1024 * 1024;

/// Section names commonly used by packers/protectors.
const SUSPICIOUS_SECTION_NAMES: &[&str] = &[
    ".adata", ".aspack", ".enigma1", ".enigma2", ".mpress1", ".mpress2", ".nsp0", ".nsp1",
    ".packed", ".petite", ".themida", ".upx", ".vmp0", ".vmp1", "mpress1", "mpress2", "upx0",
    "upx1", "upx2",
];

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

/// Extra bounded facts gathered while parsing, used by [`analyze`].
#[derive(Debug, Default)]
struct PeDetails {
    /// Whether an import data directory entry exists.
    has_import_directory: bool,
    /// Number of resource data leaves found by the bounded walk.
    resource_data_entries: usize,
    /// Whether the resource walk stopped at [`MAX_RESOURCE_DEPTH`].
    resource_depth_limited: bool,
}

/// Parse PE metadata from `data` (untrusted input).
///
/// At most [`MAX_SECTIONS`] sections are kept, imports and exports are
/// counted up to [`MAX_IMPORTS`] / [`MAX_EXPORTS`], names are truncated to
/// [`MAX_NAME_LEN`] bytes and the resource walk never descends deeper than
/// [`MAX_RESOURCE_DEPTH`]. Section entropy is computed over a bounded sample
/// (at most [`MAX_ENTROPY_SAMPLE_PER_SECTION`] bytes per section and
/// [`MAX_ENTROPY_SAMPLE_TOTAL`] per file), never over every raw slice in full.
///
/// # Errors
/// Returns [`PeError`] for non-PE or malformed input.
pub fn parse(data: &[u8]) -> Result<PeInfo, PeError> {
    parse_detailed(data).map(|(info, _details)| info)
}

/// Run static heuristics over `data` (untrusted input).
///
/// Heuristic hits are advisory: they can never make a file malicious on
/// their own, so every severity is capped at [`Severity::Medium`].
///
/// # Errors
/// Returns [`PeError`] if the input cannot be parsed.
pub fn analyze(data: &[u8]) -> Result<Vec<HeuristicHit>, PeError> {
    let (info, details) = parse_detailed(data)?;
    Ok(analyze_info(&info, &details))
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

fn parse_detailed(data: &[u8]) -> Result<(PeInfo, PeDetails), PeError> {
    let kind = FileKind::parse(data).map_err(|error| PeError::NotPe(error.to_string()))?;
    match kind {
        FileKind::Pe32 => parse_pe::<pe::ImageNtHeaders32>(data),
        FileKind::Pe64 => parse_pe::<pe::ImageNtHeaders64>(data),
        other => Err(PeError::NotPe(format!("unsupported file kind: {other:?}"))),
    }
}

fn parse_pe<'data, Pe>(data: &'data [u8]) -> Result<(PeInfo, PeDetails), PeError>
where
    Pe: ImageNtHeaders,
{
    let file: PeFile<'data, Pe> =
        PeFile::parse(data).map_err(|error| PeError::Malformed(format!("headers: {error}")))?;

    let nt_headers = file.nt_headers();
    let file_header = nt_headers.file_header();
    let optional_header = nt_headers.optional_header();

    let machine = file_header.machine.get(LE).0;
    let timestamp = file_header.time_date_stamp.get(LE);
    let subsystem = optional_header.subsystem().0;
    let entry_point = optional_header.address_of_entry_point();
    let image_base = optional_header.image_base();

    let declared_sections = usize::from(file_header.number_of_sections.get(LE));
    let mut sections = Vec::with_capacity(declared_sections.min(MAX_SECTIONS));
    let mut entropy_budget = EntropyBudget::new();
    for section in file.sections().take(MAX_SECTIONS) {
        let header = section.pe_section();
        let name = match section.name_bytes() {
            Ok(bytes) => bounded_name(bytes),
            Err(_) => String::new(),
        };
        let raw_size = header.size_of_raw_data.get(LE);
        let raw_data = raw_section_data(data, header.pointer_to_raw_data.get(LE), raw_size);
        sections.push(SectionInfo {
            name,
            virtual_size: header.virtual_size.get(LE),
            raw_size,
            characteristics: header.characteristics.get(LE).0,
            entropy: entropy_budget.entropy(raw_data),
        });
    }

    let has_import_directory = file
        .data_directory(pe::IMAGE_DIRECTORY_ENTRY_IMPORT)
        .is_some();
    let import_count = match file.imports() {
        Ok(imports) => count_bounded(imports, MAX_IMPORTS),
        Err(_) => 0,
    };
    let export_count = match file.exports() {
        Ok(exports) => count_bounded(exports, MAX_EXPORTS),
        Err(_) => 0,
    };

    let certificate = certificate_range(
        data,
        file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY),
    );
    let overlay_size = overlay_size(data, &file, optional_header.size_of_headers(), certificate);

    let (resource_data_entries, resource_depth_limited) = match file
        .data_directories()
        .resource_directory(data, &file.section_table())
    {
        Ok(Some(directory)) => walk_resources(directory),
        _ => (0, false),
    };

    let info = PeInfo {
        machine,
        subsystem,
        timestamp,
        entry_point,
        image_base,
        sections,
        import_count,
        export_count,
        has_authenticode: certificate.is_some(),
        overlay_size,
    };
    let details = PeDetails {
        has_import_directory,
        resource_data_entries,
        resource_depth_limited,
    };
    Ok((info, details))
}

/// File offset and size of the certificate table, when it is well formed.
///
/// The security directory is special: `virtual_address` is a file offset, not
/// an RVA. Both fields are validated against the input length before use.
fn certificate_range(
    data: &[u8],
    directory: Option<&pe::ImageDataDirectory>,
) -> Option<(u64, u64)> {
    let directory = directory?;
    let offset = u64::from(directory.virtual_address.get(LE));
    let size = u64::from(directory.size.get(LE));
    if offset == 0 || size < 8 {
        return None;
    }
    let file_len = match u64::try_from(data.len()) {
        Ok(len) => len,
        Err(_) => return None,
    };
    let end = offset.checked_add(size)?;
    if end > file_len {
        return None;
    }
    let start = usize::try_from(offset).ok()?;
    let length = usize::try_from(size).ok()?;
    let cert_end = start.checked_add(length)?;
    let certificate = data.get(start..cert_end)?;
    // WIN_CERTIFICATE: dwLength (u32), wRevision (u16), wCertificateType (u16).
    let length_bytes = certificate.get(..4)?;
    let length_array: [u8; 4] = length_bytes.try_into().ok()?;
    let declared = u64::from(u32::from_le_bytes(length_array));
    if declared < 8 || declared > size {
        return None;
    }
    Some((offset, end))
}

fn overlay_size<'data, Pe>(
    data: &'data [u8],
    file: &PeFile<'data, Pe>,
    headers_size: u32,
    certificate: Option<(u64, u64)>,
) -> u64
where
    Pe: ImageNtHeaders,
{
    let file_len = match u64::try_from(data.len()) {
        Ok(len) => len,
        Err(_) => return 0,
    };
    let mut image_end = u64::from(headers_size).min(file_len);
    for section in file.section_table().iter() {
        let offset = u64::from(section.pointer_to_raw_data.get(LE));
        let size = u64::from(section.size_of_raw_data.get(LE));
        let end = match offset.checked_add(size) {
            Some(end) => end.min(file_len),
            None => file_len,
        };
        image_end = image_end.max(end);
    }
    // A certificate table appended after the sections is not overlay.
    if let Some((_offset, cert_end)) = certificate {
        if cert_end >= image_end {
            image_end = cert_end.min(file_len);
        }
    }
    file_len.saturating_sub(image_end)
}

/// Bounded iterative walk of the resource directory tree.
///
/// Returns the number of data leaves and whether the depth cap was hit.
/// Tables are stored on an explicit stack, so no recursion is involved and
/// the total work is bounded by [`MAX_RESOURCE_ENTRIES`].
fn walk_resources<'data>(directory: ResourceDirectory<'data>) -> (usize, bool) {
    let mut stack: Vec<(ResourceDirectoryTable<'data>, u32)> = Vec::new();
    if let Ok(root) = directory.root() {
        stack.push((root, 0));
    }
    let mut data_entries = 0usize;
    let mut depth_limited = false;
    let mut budget = MAX_RESOURCE_ENTRIES;
    while let Some((table, depth)) = stack.pop() {
        for entry in table.entries {
            if budget == 0 {
                return (data_entries, depth_limited);
            }
            budget -= 1;
            match entry.data(directory) {
                Ok(ResourceDirectoryEntryData::Table(child)) => {
                    if depth < MAX_RESOURCE_DEPTH {
                        stack.push((child, depth.saturating_add(1)));
                    } else {
                        depth_limited = true;
                    }
                }
                Ok(ResourceDirectoryEntryData::Data(_)) => {
                    data_entries = data_entries.saturating_add(1);
                }
                Err(_) => {}
            }
        }
    }
    (data_entries, depth_limited)
}

fn count_bounded<T>(items: impl Iterator<Item = Result<T, object::Error>>, cap: usize) -> usize {
    let mut count = 0usize;
    for item in items {
        if count >= cap {
            break;
        }
        match item {
            Ok(_) => count = count.saturating_add(1),
            Err(_) => break,
        }
    }
    count
}

/// Lossy UTF-8 name, truncated to [`MAX_NAME_LEN`] input bytes.
fn bounded_name(bytes: &[u8]) -> String {
    let bounded = match bytes.get(..MAX_NAME_LEN) {
        Some(prefix) => prefix,
        None => bytes,
    };
    String::from_utf8_lossy(bounded).into_owned()
}

/// Raw section bytes, clamped to what the input actually contains.
fn raw_section_data(data: &[u8], offset: u32, size: u32) -> &[u8] {
    let start = match usize::try_from(offset) {
        Ok(start) => start,
        Err(_) => return &[],
    };
    let length = match usize::try_from(size) {
        Ok(length) => length,
        Err(_) => return &[],
    };
    let start = start.min(data.len());
    let end = match start.checked_add(length) {
        Some(end) => end.min(data.len()),
        None => data.len(),
    };
    match data.get(start..end) {
        Some(slice) => slice,
        None => &[],
    }
}

/// Entropy sampling budget shared by every section of one file.
///
/// A PE header can declare up to [`MAX_SECTIONS`] sections and sections may
/// overlap, so computing Shannon entropy over every full raw slice would let a
/// crafted 16 MiB file force gigabytes of byte counting. Each section is
/// sampled for at most [`MAX_ENTROPY_SAMPLE_PER_SECTION`] bytes and the whole
/// file for at most [`MAX_ENTROPY_SAMPLE_TOTAL`]; once the total budget is
/// exhausted later sections report an entropy of 0 without being read.
struct EntropyBudget {
    remaining: usize,
}

impl EntropyBudget {
    fn new() -> Self {
        Self {
            remaining: MAX_ENTROPY_SAMPLE_TOTAL,
        }
    }

    /// Entropy over the bounded sample of `data`, spending from the budget.
    fn entropy(&mut self, data: &[u8]) -> f32 {
        let allowed = data
            .len()
            .min(MAX_ENTROPY_SAMPLE_PER_SECTION)
            .min(self.remaining);
        self.remaining = self.remaining.saturating_sub(allowed);
        match data.get(..allowed) {
            Some(sample) => shannon_entropy(sample),
            None => 0.0,
        }
    }
}

/// Shannon entropy in bits per byte (0.0 for empty input).
fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &byte in data {
        if let Some(slot) = counts.get_mut(usize::from(byte)) {
            *slot = slot.saturating_add(1);
        }
    }
    let total = data.len() as f64;
    let mut result = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let probability = f64::from(count) / total;
            result -= probability * probability.log2();
        }
    }
    result as f32
}

fn analyze_info(info: &PeInfo, details: &PeDetails) -> Vec<HeuristicHit> {
    let mut hits = Vec::new();

    let write_execute = pe::IMAGE_SCN_MEM_WRITE.0 | pe::IMAGE_SCN_MEM_EXECUTE.0;
    if let Some(section) = info
        .sections
        .iter()
        .find(|section| section.characteristics & write_execute == write_execute)
    {
        hits.push(HeuristicHit {
            rule_id: "PE_HEUR_WX_SECTION",
            name: "Writable and executable section",
            severity: Severity::Medium,
            confidence: 60,
            description: format!("section '{}' is both writable and executable", section.name),
        });
    }

    if let Some(section) = info.sections.iter().find(|section| {
        section.raw_size >= HIGH_ENTROPY_MIN_SIZE && section.entropy >= HIGH_ENTROPY_THRESHOLD
    }) {
        hits.push(HeuristicHit {
            rule_id: "PE_HEUR_HIGH_ENTROPY_SECTION",
            name: "High entropy section",
            severity: Severity::Low,
            confidence: 45,
            description: format!(
                "section '{}' has entropy {:.2} bits/byte over {} declared raw bytes",
                section.name, section.entropy, section.raw_size
            ),
        });
    }

    if let Some(section) = info.sections.iter().find(|section| {
        SUSPICIOUS_SECTION_NAMES
            .iter()
            .any(|candidate| section.name.eq_ignore_ascii_case(candidate))
    }) {
        hits.push(HeuristicHit {
            rule_id: "PE_HEUR_SUSPICIOUS_SECTION_NAME",
            name: "Suspicious section name",
            severity: Severity::Low,
            confidence: 35,
            description: format!(
                "section name '{}' is commonly used by packers or protectors",
                section.name
            ),
        });
    }

    if info.import_count == 0 {
        let (description, confidence) = if details.has_import_directory {
            (
                "import directory is present but no imports could be read".to_string(),
                20,
            )
        } else {
            ("no import directory or imported functions".to_string(), 30)
        };
        hits.push(HeuristicHit {
            rule_id: "PE_HEUR_NO_IMPORTS",
            name: "No imports",
            severity: Severity::Low,
            confidence,
            description,
        });
    }

    if info.overlay_size >= LARGE_OVERLAY_THRESHOLD {
        hits.push(HeuristicHit {
            rule_id: "PE_HEUR_LARGE_OVERLAY",
            name: "Large overlay",
            severity: Severity::Low,
            confidence: 20,
            description: format!("{} bytes of data after the last section", info.overlay_size),
        });
    }

    if !info.has_authenticode {
        hits.push(HeuristicHit {
            rule_id: "PE_HEUR_UNSIGNED",
            name: "Unsigned binary",
            severity: Severity::Info,
            confidence: 10,
            description: "no Authenticode certificate table".to_string(),
        });
    }

    if details.resource_depth_limited {
        hits.push(HeuristicHit {
            rule_id: "PE_HEUR_DEEP_RESOURCES",
            name: "Deeply nested resources",
            severity: Severity::Low,
            confidence: 25,
            description: format!(
                "resource directory nests deeper than {} levels after {} data entries",
                MAX_RESOURCE_DEPTH, details.resource_data_entries
            ),
        });
    }

    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // ------------------------------------------------------------------
    // Minimal PE fixture builder (harmless, synthetic).
    // ------------------------------------------------------------------

    fn align_up(value: usize, alignment: usize) -> usize {
        match value.checked_add(alignment - 1) {
            Some(value) => value / alignment * alignment,
            None => value,
        }
    }

    fn put_u16(buffer: &mut [u8], at: usize, value: u16) {
        buffer[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buffer: &mut [u8], at: usize, value: u32) {
        buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buffer: &mut [u8], at: usize, value: u64) {
        buffer[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[derive(Clone, Default)]
    struct SectionSpec {
        name: [u8; 8],
        virtual_address: u32,
        virtual_size: u32,
        characteristics: u32,
        data: Vec<u8>,
    }

    impl SectionSpec {
        fn new(name: &[u8], virtual_address: u32, characteristics: u32, data: Vec<u8>) -> Self {
            let mut fixed = [0u8; 8];
            let length = name.len().min(fixed.len());
            fixed[..length].copy_from_slice(&name[..length]);
            Self {
                name: fixed,
                virtual_address,
                virtual_size: u32::try_from(data.len()).expect("fixture fits u32"),
                characteristics,
                data,
            }
        }
    }

    #[derive(Clone)]
    struct PeSpec {
        pe64: bool,
        machine: u16,
        subsystem: u16,
        timestamp: u32,
        entry_point: u32,
        image_base: u64,
        sections: Vec<SectionSpec>,
        directories: Vec<(usize, u32, u32)>,
        certificate: Option<Vec<u8>>,
        overlay: Vec<u8>,
    }

    impl Default for PeSpec {
        fn default() -> Self {
            Self {
                pe64: false,
                machine: 0x014c, // IMAGE_FILE_MACHINE_I386
                subsystem: 3,    // IMAGE_SUBSYSTEM_WINDOWS_CUI
                timestamp: 0x1234_5678,
                entry_point: 0x1000,
                image_base: 0x0040_0000,
                sections: Vec::new(),
                directories: Vec::new(),
                certificate: None,
                overlay: Vec::new(),
            }
        }
    }

    impl PeSpec {
        fn headers_size(&self) -> usize {
            let optional_size = if self.pe64 { 240 } else { 224 };
            align_up(
                0x40 + 4 + 20 + optional_size + 40 * self.sections.len(),
                0x200,
            )
        }

        fn build(&self) -> Vec<u8> {
            let optional_size: usize = if self.pe64 { 240 } else { 224 };
            let headers_size = self.headers_size();
            let mut raw_offsets = Vec::with_capacity(self.sections.len());
            let mut cursor = headers_size;
            for section in &self.sections {
                raw_offsets.push(cursor);
                cursor = cursor.saturating_add(section.data.len());
            }
            let certificate_offset = cursor;
            if let Some(certificate) = &self.certificate {
                cursor = cursor.saturating_add(certificate.len());
            }
            let overlay_offset = cursor;
            let total = cursor.saturating_add(self.overlay.len());
            let mut out = vec![0u8; total];

            out[0..2].copy_from_slice(b"MZ");
            put_u32(&mut out, 0x3c, 0x40);
            out[0x40..0x44].copy_from_slice(b"PE\0\0");

            let coff = 0x44;
            put_u16(&mut out, coff, self.machine);
            put_u16(
                &mut out,
                coff + 2,
                u16::try_from(self.sections.len()).expect("fixture section count"),
            );
            put_u32(&mut out, coff + 4, self.timestamp);
            put_u32(&mut out, coff + 8, 0);
            put_u32(&mut out, coff + 12, 0);
            put_u16(
                &mut out,
                coff + 16,
                u16::try_from(optional_size).expect("fixture optional size"),
            );
            put_u16(&mut out, coff + 18, if self.pe64 { 0x0022 } else { 0x0102 });

            let opt = 0x58;
            put_u16(&mut out, opt, if self.pe64 { 0x20b } else { 0x10b });
            out[opt + 2] = 14;
            out[opt + 3] = 0;
            put_u32(&mut out, opt + 16, self.entry_point);
            if self.pe64 {
                put_u64(&mut out, opt + 24, self.image_base);
            } else {
                put_u32(&mut out, opt + 28, self.image_base as u32);
            }
            put_u32(&mut out, opt + 32, 0x1000);
            put_u32(&mut out, opt + 36, 0x200);
            put_u16(&mut out, opt + 40, 6);
            put_u16(&mut out, opt + 48, 6);
            put_u32(&mut out, opt + 56, self.image_size() as u32);
            put_u32(
                &mut out,
                opt + 60,
                u32::try_from(headers_size).expect("fixture headers"),
            );
            put_u16(&mut out, opt + 68, self.subsystem);
            let number_offset = if self.pe64 { 108 } else { 92 };
            put_u32(&mut out, opt + number_offset, 16);
            let directories = opt + if self.pe64 { 112 } else { 96 };
            for &(index, address, size) in &self.directories {
                put_u32(&mut out, directories + index * 8, address);
                put_u32(&mut out, directories + index * 8 + 4, size);
            }

            let section_table = opt + optional_size;
            for (index, section) in self.sections.iter().enumerate() {
                let at = section_table + index * 40;
                out[at..at + 8].copy_from_slice(&section.name);
                put_u32(&mut out, at + 8, section.virtual_size);
                put_u32(&mut out, at + 12, section.virtual_address);
                put_u32(
                    &mut out,
                    at + 16,
                    u32::try_from(section.data.len()).expect("fixture raw size"),
                );
                put_u32(
                    &mut out,
                    at + 20,
                    u32::try_from(raw_offsets[index]).expect("fixture raw offset"),
                );
                put_u32(&mut out, at + 36, section.characteristics);
            }

            for (section, offset) in self.sections.iter().zip(&raw_offsets) {
                let end = offset + section.data.len();
                out[*offset..end].copy_from_slice(&section.data);
            }
            if let Some(certificate) = &self.certificate {
                let end = certificate_offset + certificate.len();
                out[certificate_offset..end].copy_from_slice(certificate);
            }
            let overlay_end = overlay_offset + self.overlay.len();
            out[overlay_offset..overlay_end].copy_from_slice(&self.overlay);
            out
        }

        fn image_size(&self) -> usize {
            let mut size = self.headers_size();
            for section in &self.sections {
                let span = align_up(
                    usize::try_from(section.virtual_size)
                        .unwrap_or(0)
                        .max(section.data.len()),
                    0x1000,
                );
                let end = (section.virtual_address as usize).saturating_add(span);
                size = size.max(end);
            }
            size
        }
    }

    fn import_section_data(thunk_count: usize) -> Vec<u8> {
        let name_offset = 0x28usize;
        let thunk_offset = 0x40usize;
        let hint_name_offset = thunk_offset + (thunk_count + 1) * 4;
        let mut data = vec![0u8; hint_name_offset + 2 + 13];
        put_u32(&mut data, 0, 0x1000 + thunk_offset as u32);
        put_u32(&mut data, 12, 0x1000 + name_offset as u32);
        put_u32(&mut data, 16, 0x1000 + thunk_offset as u32);
        data[name_offset..name_offset + 13].copy_from_slice(b"KERNEL32.dll\0");
        for index in 0..thunk_count {
            put_u32(
                &mut data,
                thunk_offset + index * 4,
                0x1000 + hint_name_offset as u32,
            );
        }
        data[hint_name_offset..hint_name_offset + 13].copy_from_slice(b"LoadLibraryA\0");
        data
    }

    fn export_section_data(function_count: usize) -> Vec<u8> {
        let address_offset = 0x100usize;
        let mut data = vec![0u8; address_offset + function_count * 4];
        put_u32(&mut data, 16, 1); // ordinal base
        put_u32(
            &mut data,
            20,
            u32::try_from(function_count).expect("fixture export count"),
        );
        put_u32(&mut data, 24, 0); // number of names
        put_u32(&mut data, 28, 0x1000 + address_offset as u32);
        for index in 0..function_count {
            put_u32(&mut data, address_offset + index * 4, 0x9000);
        }
        data
    }

    fn pe32_with_section(name: &[u8], characteristics: u32, data: Vec<u8>) -> PeSpec {
        let mut spec = PeSpec::default();
        spec.sections
            .push(SectionSpec::new(name, 0x1000, characteristics, data));
        spec
    }

    fn pe32_with_imports(thunk_count: usize) -> PeSpec {
        let data = import_section_data(thunk_count);
        let mut spec = PeSpec::default();
        spec.directories
            .push((1, 0x1000, u32::try_from(data.len()).expect("import size")));
        spec.sections
            .push(SectionSpec::new(b".idata", 0x1000, 0xC000_0040, data));
        spec
    }

    fn pe32_with_exports(function_count: usize) -> PeSpec {
        let data = export_section_data(function_count);
        let mut spec = PeSpec::default();
        spec.directories
            .push((0, 0x1000, u32::try_from(data.len()).expect("export size")));
        spec.sections
            .push(SectionSpec::new(b".edata", 0x1000, 0x4000_0040, data));
        spec
    }

    fn has_rule(hits: &[HeuristicHit], rule_id: &str) -> bool {
        hits.iter().any(|hit| hit.rule_id == rule_id)
    }

    // ------------------------------------------------------------------
    // parse
    // ------------------------------------------------------------------

    #[test]
    fn minimal_pe32_parses_metadata() {
        let spec = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 512]);
        let info = parse(&spec.build()).expect("valid PE32");
        assert_eq!(info.machine, 0x014c);
        assert_eq!(info.subsystem, 3);
        assert_eq!(info.timestamp, 0x1234_5678);
        assert_eq!(info.entry_point, 0x1000);
        assert_eq!(info.image_base, 0x0040_0000);
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].name, ".text");
        assert_eq!(info.sections[0].raw_size, 512);
        assert_eq!(info.import_count, 0);
        assert_eq!(info.export_count, 0);
        assert!(!info.has_authenticode);
        assert_eq!(info.overlay_size, 0);
    }

    #[test]
    fn pe64_parses_metadata() {
        let mut spec = PeSpec {
            pe64: true,
            machine: 0x8664,
            image_base: 0x0000_0001_4000_0000,
            ..PeSpec::default()
        };
        spec.sections.push(SectionSpec::new(
            b".text",
            0x1000,
            0x6000_0020,
            vec![0xCC; 128],
        ));
        let info = parse(&spec.build()).expect("valid PE32+");
        assert_eq!(info.machine, 0x8664);
        assert_eq!(info.image_base, 0x0000_0001_4000_0000);
        assert_eq!(info.sections.len(), 1);
    }

    #[test]
    fn section_entropy_is_computed() {
        let uniform: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let info =
            parse(&pe32_with_section(b".data", 0x4000_0040, uniform).build()).expect("valid PE");
        assert!((info.sections[0].entropy - 8.0).abs() < 0.01);

        let zeros = parse(&pe32_with_section(b".bss", 0xC000_0080, vec![0; 4096]).build())
            .expect("valid PE");
        assert_eq!(zeros.sections[0].entropy, 0.0);
    }

    #[test]
    fn entropy_is_sampled_with_bounded_budgets() {
        // An oversized section is sampled only up to the per-section cap: the
        // first 1 MiB is uniform (entropy 8.0) and the rest is zeros, so
        // counting every byte would report a much lower value.
        let mut data: Vec<u8> = (0..=255u8)
            .cycle()
            .take(MAX_ENTROPY_SAMPLE_PER_SECTION)
            .collect();
        data.resize(MAX_ENTROPY_SAMPLE_PER_SECTION * 2, 0);
        let info = parse(&pe32_with_section(b".big", 0x4000_0040, data).build()).expect("valid PE");
        assert_eq!(
            info.sections[0].raw_size as usize,
            MAX_ENTROPY_SAMPLE_PER_SECTION * 2
        );
        assert!((info.sections[0].entropy - 8.0).abs() < 0.01);

        // The total budget is shared and short-circuits once exhausted.
        let uniform: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        let mut budget = EntropyBudget { remaining: 16 };
        assert!((budget.entropy(&uniform) - 4.0).abs() < 0.01);
        assert_eq!(budget.remaining, 0);
        assert_eq!(
            budget.entropy(&uniform),
            0.0,
            "an exhausted budget must sample nothing"
        );
    }

    #[test]
    fn overlay_size_is_reported() {
        let mut spec = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 128]);
        spec.overlay = vec![0xAB; 1234];
        let info = parse(&spec.build()).expect("valid PE");
        assert_eq!(info.overlay_size, 1234);
    }

    #[test]
    fn authenticode_presence_is_detected() {
        let mut certificate = vec![0u8; 16];
        put_u32(&mut certificate, 0, 16);
        put_u16(&mut certificate, 4, 0x0200);
        put_u16(&mut certificate, 6, 0x0002);
        let mut spec = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 128]);
        spec.certificate = Some(certificate.clone());
        let cert_offset = spec.headers_size() + 128;
        spec.directories.push((
            4,
            u32::try_from(cert_offset).expect("cert offset"),
            u32::try_from(certificate.len()).expect("cert size"),
        ));
        spec.overlay = vec![0x11; 64];
        let info = parse(&spec.build()).expect("valid PE");
        assert!(info.has_authenticode);
        assert_eq!(info.overlay_size, 64);
    }

    #[test]
    fn invalid_certificate_directory_is_not_authenticode() {
        let mut spec = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 128]);
        spec.directories.push((4, u32::MAX - 4, 16));
        let info = parse(&spec.build()).expect("valid PE");
        assert!(!info.has_authenticode);
    }

    #[test]
    fn imports_are_counted() {
        let info = parse(&pe32_with_imports(3).build()).expect("valid PE");
        assert_eq!(info.import_count, 3);
    }

    #[test]
    fn exports_are_counted() {
        let info = parse(&pe32_with_exports(5).build()).expect("valid PE");
        assert_eq!(info.export_count, 5);
    }

    #[test]
    fn section_cap_is_enforced() {
        let mut spec = PeSpec::default();
        for index in 0..100u32 {
            spec.sections.push(SectionSpec::new(
                b".s",
                index.saturating_mul(0x1000),
                0x4000_0040,
                vec![0x41],
            ));
        }
        let info = parse(&spec.build()).expect("valid PE");
        assert_eq!(info.sections.len(), MAX_SECTIONS);
    }

    #[test]
    fn import_cap_is_enforced() {
        let info = parse(&pe32_with_imports(5000).build()).expect("valid PE");
        assert_eq!(info.import_count, MAX_IMPORTS);
    }

    #[test]
    fn export_cap_is_enforced() {
        let info = parse(&pe32_with_exports(5000).build()).expect("valid PE");
        assert_eq!(info.export_count, MAX_EXPORTS);
    }

    #[test]
    fn bounded_name_truncates_and_is_lossy() {
        let long = vec![b'a'; MAX_NAME_LEN + 50];
        assert_eq!(bounded_name(&long).len(), MAX_NAME_LEN);
        let invalid = [0xff, 0xfe];
        assert!(bounded_name(&invalid).contains('\u{fffd}'));
    }

    #[test]
    fn raw_section_data_is_clamped_to_input() {
        let data = [1u8, 2, 3, 4];
        assert_eq!(raw_section_data(&data, 2, 2), &[3, 4]);
        assert_eq!(raw_section_data(&data, 2, 100), &[3, 4]);
        assert!(raw_section_data(&data, 100, 2).is_empty());
        assert!(raw_section_data(&data, u32::MAX, u32::MAX).is_empty());
    }

    #[test]
    fn empty_input_is_an_error() {
        assert!(matches!(parse(&[]), Err(PeError::NotPe(_))));
    }

    #[test]
    fn non_pe_magic_is_an_error() {
        let elf = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert!(matches!(parse(elf), Err(PeError::NotPe(_))));
    }

    #[test]
    fn truncated_headers_are_an_error() {
        let fixture = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 512]).build();
        assert!(parse(fixture.get(..0x50).expect("prefix")).is_err());
        assert!(parse(fixture.get(..0x100).expect("prefix")).is_err());
    }

    #[test]
    fn corrupted_nt_headers_offset_is_an_error() {
        let mut fixture = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 512]).build();
        put_u32(&mut fixture, 0x3c, u32::MAX);
        assert!(parse(&fixture).is_err());
    }

    #[test]
    fn absurd_section_count_is_an_error() {
        let mut fixture = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 512]).build();
        put_u16(&mut fixture, 0x46, u16::MAX);
        assert!(matches!(parse(&fixture), Err(PeError::Malformed(_))));
    }

    #[test]
    fn random_bytes_are_an_error() {
        let mut state = 0x1234_5678_9abc_def0u64;
        let bytes: Vec<u8> = (0..4096)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            })
            .collect();
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn resource_walk_respects_depth_cap() {
        fn chain(levels: usize) -> Vec<u8> {
            let table_size = 32usize;
            let data_offset = levels * table_size;
            let mut blob = vec![0u8; data_offset + 16];
            for level in 0..levels {
                let at = level * table_size;
                put_u32(&mut blob, at + 12, 1);
                let entry = at + 16;
                put_u32(&mut blob, entry, 1);
                if level + 1 < levels {
                    let child = ((level + 1) * table_size) as u32 | 0x8000_0000;
                    put_u32(&mut blob, entry + 4, child);
                } else {
                    put_u32(&mut blob, entry + 4, data_offset as u32);
                }
            }
            blob
        }

        let shallow = chain(3);
        let (entries, limited) = walk_resources(ResourceDirectory::new(&shallow));
        assert_eq!(entries, 1);
        assert!(!limited);

        let deep = chain(12);
        let (entries, limited) = walk_resources(ResourceDirectory::new(&deep));
        assert_eq!(entries, 0);
        assert!(limited);

        // A self-referential table terminates at the depth cap.
        let mut cyclic = vec![0u8; 32];
        put_u32(&mut cyclic, 12, 1);
        put_u32(&mut cyclic, 16, 1);
        put_u32(&mut cyclic, 20, 0x8000_0000);
        let (_entries, limited) = walk_resources(ResourceDirectory::new(&cyclic));
        assert!(limited);
    }

    // ------------------------------------------------------------------
    // analyze
    // ------------------------------------------------------------------

    #[test]
    fn analyze_flags_wx_section() {
        let spec = pe32_with_section(
            b".text",
            pe::IMAGE_SCN_MEM_WRITE.0 | pe::IMAGE_SCN_MEM_EXECUTE.0,
            vec![0x90; 256],
        );
        let hits = analyze(&spec.build()).expect("valid PE");
        assert!(has_rule(&hits, "PE_HEUR_WX_SECTION"));
    }

    #[test]
    fn analyze_flags_high_entropy_section() {
        let uniform: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let hits =
            analyze(&pe32_with_section(b".data", 0x4000_0040, uniform).build()).expect("valid PE");
        assert!(has_rule(&hits, "PE_HEUR_HIGH_ENTROPY_SECTION"));
    }

    #[test]
    fn analyze_flags_suspicious_section_name() {
        let hits = analyze(&pe32_with_section(b"UPX0", 0x6000_0020, vec![0x90; 64]).build())
            .expect("valid PE");
        assert!(has_rule(&hits, "PE_HEUR_SUSPICIOUS_SECTION_NAME"));
    }

    #[test]
    fn analyze_flags_missing_imports() {
        let hits = analyze(&pe32_with_section(b".text", 0x6000_0020, vec![0x90; 64]).build())
            .expect("valid PE");
        assert!(has_rule(&hits, "PE_HEUR_NO_IMPORTS"));

        let hits = analyze(&pe32_with_imports(3).build()).expect("valid PE");
        assert!(!has_rule(&hits, "PE_HEUR_NO_IMPORTS"));
    }

    #[test]
    fn analyze_flags_large_overlay() {
        let mut spec = pe32_with_section(b".text", 0x6000_0020, vec![0x90; 64]);
        spec.overlay = vec![0u8; 2 * 1024 * 1024];
        let hits = analyze(&spec.build()).expect("valid PE");
        assert!(has_rule(&hits, "PE_HEUR_LARGE_OVERLAY"));
    }

    #[test]
    fn analyze_flags_unsigned_binary() {
        let hits = analyze(&pe32_with_section(b".text", 0x6000_0020, vec![0x90; 64]).build())
            .expect("valid PE");
        assert!(has_rule(&hits, "PE_HEUR_UNSIGNED"));
    }

    #[test]
    fn heuristic_severity_never_exceeds_medium() {
        let uniform: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let mut spec = pe32_with_section(
            b"UPX0",
            pe::IMAGE_SCN_MEM_WRITE.0 | pe::IMAGE_SCN_MEM_EXECUTE.0,
            uniform,
        );
        spec.overlay = vec![0u8; 2 * 1024 * 1024];
        let hits = analyze(&spec.build()).expect("valid PE");
        assert!(!hits.is_empty());
        for hit in &hits {
            assert!(hit.severity <= Severity::Medium, "{}", hit.rule_id);
            assert!(hit.confidence <= 100);
            assert!(!hit.rule_id.is_empty());
        }
    }

    #[test]
    fn analyze_rejects_non_pe() {
        assert!(analyze(b"not a pe").is_err());
    }

    // ------------------------------------------------------------------
    // property tests
    // ------------------------------------------------------------------

    proptest! {
        #[test]
        fn parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = parse(&data);
        }

        #[test]
        fn analyze_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = analyze(&data);
        }

        #[test]
        fn mutated_pe_never_panics(mutations in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut data = pe32_with_imports(3).build();
            for (index, byte) in mutations.iter().enumerate() {
                let slot = index % data.len();
                data[slot] = *byte;
            }
            let _ = parse(&data);
            let _ = analyze(&data);
        }
    }
}
