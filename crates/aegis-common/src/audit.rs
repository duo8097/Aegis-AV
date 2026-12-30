//! Append-only, integrity-protected audit log.
//!
//! The audit log is separate from diagnostic logs and must never drop
//! records: writes are blocking and durable, and security actions fail when
//! their audit record cannot be committed (ADR-018).
//!
//! # Record format
//!
//! Records are newline-delimited JSON objects with these fields:
//!
//! - `seq`: strictly increasing sequence number, starting at 1;
//! - `timestamp`: **seconds since the Unix epoch** (`1970-01-01T00:00:00Z`),
//!   which is UTC by definition;
//! - `event`: the stable event kind (for example `quarantined`);
//! - `details`: the event payload as a canonical [`serde_json::Value`];
//! - `prev_mac`: hex of the previous record's MAC, 64 zeros for the first
//!   record;
//! - `mac`: hex of this record's HMAC-SHA256.
//!
//! # Canonical MAC input
//!
//! `mac = HMAC-SHA256(key, canonical)` where `canonical` is the UTF-8 byte
//! string
//!
//! ```text
//! "aegis-audit-v1\n"
//! || seq in decimal ASCII || "\n"
//! || timestamp in decimal ASCII || "\n"
//! || event kind || "\n"
//! || serde_json::to_string(details) || "\n"
//! || lowercase hex(prev_mac)
//! ```
//!
//! `serde_json::to_string` is canonical because this workspace does not enable
//! `preserve_order`: object keys are sorted, there is no insignificant
//! whitespace, and strings are escaped (so a value never contains a literal
//! newline). The event kind is rejected if it contains a line break, which
//! makes the newline framing unambiguous.
//!
//! # Files
//!
//! - `audit-active.jsonl`: the segment currently being appended to.
//! - `audit-<first_seq>-<last_seq>.jsonl`: closed, rotated segments (both
//!   numbers zero-padded to 20 digits). The chain continues across them.
//! - `audit.head`: the head checkpoint (`{"seq":N,"mac":"..."}`) written
//!   durably after every append, so truncation is detectable.
//!
//! Segments are rotated by size (16 MiB by default).
//!
//! # Single writer
//!
//! One writer per directory is enforced, not assumed: [`AuditLog::open`] keeps
//! the active segment open for the log's lifetime with an exclusive share mode
//! on Windows (`share_mode(0)`), so a second writer fails closed instead of
//! interleaving appends and breaking the chain. Head checkpoint replacement
//! uses a unique temporary name (process id plus a monotonic counter), so
//! concurrent writers can never rename each other's temp file away. On other
//! platforms the operating system has no equivalent std-level lock here; the
//! limitation is documented in `open_locked` and callers must not run two
//! writers on the same directory.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rand::RngCore;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Default size at which the active segment is rotated.
const DEFAULT_ROTATION_LIMIT: u64 = 16 * 1024 * 1024;
/// Name of the active segment.
const ACTIVE_FILE: &str = "audit-active.jsonl";
/// Name of the durable head checkpoint.
const HEAD_FILE: &str = "audit.head";
/// Prefix of the temporary file used to replace the head checkpoint.
///
/// The full name also contains the process id and a monotonic counter, so two
/// writers (or two appends in one process) never share a temporary file.
const HEAD_TEMP_PREFIX: &str = "audit.head";

/// Monotonic suffix for head temporary file names.
static HEAD_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
/// Prefix of rotated segment names.
const SEGMENT_PREFIX: &str = "audit-";
/// Suffix of segment names.
const SEGMENT_SUFFIX: &str = ".jsonl";
/// Longest accepted record line; longer lines are rejected as malformed.
const MAX_RECORD_BYTES: usize = 1024 * 1024;
/// Domain separator of the canonical MAC input.
const MAC_DOMAIN: &[u8] = b"aegis-audit-v1\n";

/// One auditable event.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    /// A scan started.
    ScanStarted {
        /// Scan mode (quick, full, custom).
        mode: String,
        /// Number of roots.
        roots: usize,
    },
    /// A scan finished.
    ScanFinished {
        /// Files examined.
        scanned: usize,
        /// Files with a malicious verdict.
        malicious: usize,
        /// Files not fully analyzed.
        incomplete: usize,
    },
    /// A file matched an exclusion pattern.
    ExclusionMatched {
        /// Excluded path.
        path: String,
        /// Pattern that matched.
        pattern: String,
    },
    /// A file was detected.
    Detection {
        /// File path.
        path: String,
        /// Verdict.
        verdict: String,
        /// Rule ids.
        rule_ids: Vec<String>,
    },
    /// A quarantine is about to be attempted (written before acting).
    QuarantineIntent {
        /// Original path.
        original_path: String,
        /// SHA-256 of the content.
        sha256: String,
    },
    /// An item was quarantined.
    Quarantined {
        /// Quarantine item id.
        item_id: String,
        /// Original path.
        original_path: String,
        /// SHA-256 of the content.
        sha256: String,
    },
    /// A restore is about to be attempted (written before acting).
    RestoreIntent {
        /// Quarantine item id.
        item_id: String,
    },
    /// An item was restored.
    Restored {
        /// Quarantine item id.
        item_id: String,
        /// Destination path.
        destination: String,
    },
    /// A purge is about to be attempted (written before acting).
    PurgeIntent {
        /// Quarantine item id.
        item_id: String,
    },
    /// An item was purged.
    Purged {
        /// Quarantine item id.
        item_id: String,
    },
    /// The configuration changed.
    ConfigurationChanged {
        /// Configuration path.
        path: String,
    },
}

impl AuditEvent {
    /// Stable event kind written to the log.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ScanStarted { .. } => "scan_started",
            Self::ScanFinished { .. } => "scan_finished",
            Self::ExclusionMatched { .. } => "exclusion_matched",
            Self::Detection { .. } => "detection",
            Self::QuarantineIntent { .. } => "quarantine_intent",
            Self::Quarantined { .. } => "quarantined",
            Self::RestoreIntent { .. } => "restore_intent",
            Self::Restored { .. } => "restored",
            Self::PurgeIntent { .. } => "purge_intent",
            Self::Purged { .. } => "purged",
            Self::ConfigurationChanged { .. } => "configuration_changed",
        }
    }

    /// Canonical details used for the MAC and the log record.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the details cannot be serialized.
    pub fn details(&self) -> Result<serde_json::Value, AuditError> {
        serde_json::to_value(self).map_err(AuditError::from)
    }
}

/// Error from the audit log.
#[derive(Debug, Error)]
pub enum AuditError {
    /// File-system failure.
    #[error("audit I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The chain does not verify.
    #[error("audit chain is broken at sequence {0}")]
    BrokenChain(u64),
    /// The key is missing or unusable.
    #[error("audit key error: {0}")]
    Key(String),
    /// A record is malformed.
    #[error("invalid audit record: {0}")]
    InvalidRecord(String),
    /// JSON serialization failure.
    #[error("audit serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Another writer holds the audit log.
    #[error("audit log is locked by another writer: {0}")]
    Locked(String),
}

/// Result of verifying the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerification {
    /// Records verified.
    pub records: u64,
    /// Last verified sequence number (0 when the log is empty).
    pub last_sequence: u64,
}

/// One parsed audit record.
///
/// Produced by [`parse_record`]; the raw hex fields are decoded and the
/// structure is validated, but the MAC is not checked here (that needs the
/// key and the preceding record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    seq: u64,
    timestamp: u64,
    event: String,
    details: serde_json::Value,
    prev_mac: [u8; 32],
    mac: [u8; 32],
}

impl AuditRecord {
    /// Sequence number of this record.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.seq
    }

    /// UTC timestamp in seconds since the Unix epoch.
    #[must_use]
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Stable event kind.
    #[must_use]
    pub fn event(&self) -> &str {
        &self.event
    }

    /// Event payload.
    #[must_use]
    pub fn details(&self) -> &serde_json::Value {
        &self.details
    }

    /// MAC of the previous record (all zeros for the first record).
    #[must_use]
    pub fn previous_mac(&self) -> &[u8; 32] {
        &self.prev_mac
    }

    /// MAC stored with this record.
    #[must_use]
    pub fn mac(&self) -> &[u8; 32] {
        &self.mac
    }
}

/// On-disk record shape. Kept private: callers use [`AuditRecord`].
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecord {
    seq: u64,
    timestamp: u64,
    event: String,
    details: serde_json::Value,
    prev_mac: String,
    mac: String,
}

/// Parse and structurally validate one audit record line.
///
/// This is the untrusted-input entry point used by the `audit_record` fuzz
/// target: it never panics, whatever the bytes are.
///
/// # Errors
/// Returns [`AuditError::InvalidRecord`] when the line is not a well-formed
/// record (bad JSON, empty/control-character event kind, or a MAC field that
/// is not 64 hex characters).
pub fn parse_record(line: &[u8]) -> Result<AuditRecord, AuditError> {
    let wire: WireRecord = serde_json::from_slice(line)
        .map_err(|error| AuditError::InvalidRecord(error.to_string()))?;
    if wire.event.is_empty()
        || wire
            .event
            .chars()
            .any(|c| c == '\n' || c == '\r' || c.is_control())
    {
        return Err(AuditError::InvalidRecord(
            "event kind is empty or contains control characters".to_owned(),
        ));
    }
    let prev_mac = hex_decode(&wire.prev_mac)
        .ok_or_else(|| AuditError::InvalidRecord("prev_mac is not 64 hex characters".to_owned()))?;
    let mac = hex_decode(&wire.mac)
        .ok_or_else(|| AuditError::InvalidRecord("mac is not 64 hex characters".to_owned()))?;
    Ok(AuditRecord {
        seq: wire.seq,
        timestamp: wire.timestamp,
        event: wire.event,
        details: wire.details,
        prev_mac,
        mac,
    })
}

/// Append-only HMAC-chained audit log.
pub struct AuditLog {
    directory: PathBuf,
    key: [u8; 32],
    segment: Option<File>,
    segment_first_seq: u64,
    segment_len: u64,
    next_seq: u64,
    last_mac: [u8; 32],
    rotation_limit: u64,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditLog")
            .field("directory", &self.directory)
            .field("segment_first_seq", &self.segment_first_seq)
            .field("segment_len", &self.segment_len)
            .field("next_seq", &self.next_seq)
            .field("rotation_limit", &self.rotation_limit)
            .finish_non_exhaustive()
    }
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        self.key.zeroize();
        self.last_mac.zeroize();
    }
}

impl AuditLog {
    /// Open (or create) the log in `dir` using a 32-byte MAC key.
    ///
    /// The existing chain is verified before appending, including the head
    /// checkpoint.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the directory or log files cannot be used or
    /// the existing chain does not verify.
    pub fn open(dir: &Path, key: &[u8; 32]) -> Result<Self, AuditError> {
        Self::open_inner(dir, key, DEFAULT_ROTATION_LIMIT)
    }

    fn open_inner(dir: &Path, key: &[u8; 32], rotation_limit: u64) -> Result<Self, AuditError> {
        fs::create_dir_all(dir)?;
        let active = dir.join(ACTIVE_FILE);
        // Take the single-writer lock before touching the chain. Without it,
        // two writers would race on the head checkpoint and interleave
        // appends, permanently breaking the chain. The handle is held for the
        // whole `AuditLog` lifetime.
        let mut segment = match open_locked(&active) {
            Ok(segment) => segment,
            Err(error) if is_sharing_violation(&error) => {
                return Err(AuditError::Locked(format!(
                    "{} is held by another writer (process or open handle)",
                    active.display()
                )));
            }
            Err(error) => return Err(error.into()),
        };

        // A crash during `append` can leave a partial final line. Repair it
        // before verification; the head checkpoint still detects any loss of
        // complete records. The locked handle is used for the repair so no
        // second handle is needed.
        repair_incomplete_tail(&mut segment)?;
        let chain = verify_chain(dir, key, Some(&segment))?;
        let (next_seq, last_mac) = match chain.last {
            Some((seq, mac)) => {
                let next = seq.checked_add(1).ok_or_else(|| {
                    AuditError::InvalidRecord("audit sequence overflow".to_owned())
                })?;
                (next, mac)
            }
            None => (1, [0u8; 32]),
        };

        // The head is a lower bound: advance it after a crash between writing
        // a record and its checkpoint.
        if let Some((seq, mac)) = chain.last {
            let needs_update = match read_head(dir)? {
                Some(head) => head.seq < seq,
                None => true,
            };
            if needs_update {
                write_head(dir, seq, &mac)?;
            }
        }

        let segment_len = segment.metadata()?.len();
        let segment_first_seq = match first_sequence(&mut segment)? {
            Some(seq) => seq,
            None => next_seq,
        };

        Ok(Self {
            directory: dir.to_path_buf(),
            key: *key,
            segment: Some(segment),
            segment_first_seq,
            segment_len,
            next_seq,
            last_mac,
            rotation_limit,
        })
    }

    /// Append one event durably and return its sequence number.
    ///
    /// The record is written and flushed to disk, then the head checkpoint is
    /// replaced durably before success is reported.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the record cannot be written and flushed.
    pub fn append(&mut self, event: &AuditEvent) -> Result<u64, AuditError> {
        self.rotate_if_needed()?;

        let seq = self.next_seq;
        let timestamp = unix_timestamp()?;
        let event_kind = event.kind();
        let details = event.details()?;
        let mac = compute_mac(
            &self.key,
            seq,
            timestamp,
            event_kind,
            &details,
            &self.last_mac,
        )?;

        let wire = WireRecord {
            seq,
            timestamp,
            event: event_kind.to_owned(),
            details,
            prev_mac: hex_encode(&self.last_mac),
            mac: hex_encode(&mac),
        };
        let mut line = serde_json::to_vec(&wire)?;
        // The same limit `verify` enforces on read: never write a record that
        // could not be verified back.
        if line.len() > MAX_RECORD_BYTES {
            return Err(AuditError::InvalidRecord(format!(
                "audit record exceeds {MAX_RECORD_BYTES} bytes"
            )));
        }
        line.push(b'\n');

        let Some(segment) = self.segment.as_mut() else {
            return Err(AuditError::Io(std::io::Error::other(
                "audit segment is not open",
            )));
        };
        // The exclusive writer lock makes seek-to-end plus write an append:
        // nobody else can move the end of the file in between.
        segment.seek(SeekFrom::End(0))?;
        segment.write_all(&line)?;
        segment.sync_all()?;

        // Keep the in-memory state in sync with the durable record even if the
        // checkpoint write below fails, so a retry never reuses a sequence.
        self.segment_len = self.segment_len.saturating_add(line.len() as u64);
        self.next_seq = seq
            .checked_add(1)
            .ok_or_else(|| AuditError::InvalidRecord("audit sequence overflow".to_owned()))?;
        self.last_mac = mac;

        // The action is only "recorded" once the checkpoint is durable.
        write_head(&self.directory, seq, &mac)?;
        Ok(seq)
    }

    /// Rotate the active segment when it reached the size limit.
    fn rotate_if_needed(&mut self) -> Result<(), AuditError> {
        if self.segment_len == 0 || self.segment_len < self.rotation_limit {
            return Ok(());
        }

        let last_seq = self.next_seq.saturating_sub(1);
        let target = self
            .directory
            .join(segment_file_name(self.segment_first_seq, last_seq));
        let active = self.directory.join(ACTIVE_FILE);

        // The exclusive handle must be released before the rename: a handle
        // that shares nothing also blocks renaming the file it is open on.
        // Reacquiring immediately afterwards keeps the unprotected window
        // tiny; if a peer wins the race, the reopen below fails and this
        // writer fails closed instead of corrupting the chain.
        if let Some(segment) = self.segment.take() {
            segment.sync_all()?;
            drop(segment);
        }
        match fs::rename(&active, &target) {
            Ok(()) => {
                self.segment_first_seq = self.next_seq;
                self.segment_len = 0;
            }
            Err(error) => {
                // Keep writing to the active file; report the failure so the
                // caller can fail closed instead of silently losing rotation.
                self.segment = Some(open_locked(&active)?);
                return Err(error.into());
            }
        }
        self.segment = Some(open_locked(&active)?);
        Ok(())
    }

    /// Verify the whole chain in `dir`.
    ///
    /// # Errors
    /// Returns [`AuditError::BrokenChain`] if a MAC, link, sequence number or
    /// the head checkpoint does not match, or [`AuditError::InvalidRecord`] if
    /// a record is malformed.
    pub fn verify(dir: &Path, key: &[u8; 32]) -> Result<AuditVerification, AuditError> {
        let chain = verify_chain(dir, key, None)?;
        let last_sequence = match chain.last {
            Some((seq, _)) => seq,
            None => 0,
        };
        Ok(AuditVerification {
            records: chain.records,
            last_sequence,
        })
    }

    /// Load the DPAPI-protected key at `path`, creating it if missing.
    ///
    /// The key is 32 random bytes stored through machine-scope DPAPI.
    /// Creation is exclusive (`create_new`), so concurrent creators cannot
    /// clobber each other; a torn write is detected as a [`AuditError::Key`]
    /// on the next load.
    ///
    /// # Errors
    /// Returns [`AuditError`] if the key cannot be read, created or protected.
    pub fn load_or_create_key(path: &Path) -> Result<[u8; 32], AuditError> {
        match fs::read(path) {
            Ok(protected) => return decode_key(&protected),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        let protected = match crate::win32::dpapi_protect(&key) {
            Ok(protected) => Zeroizing::new(protected),
            Err(error) => {
                key.zeroize();
                return Err(AuditError::Key(error.to_string()));
            }
        };

        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(&protected).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(path);
                    key.zeroize();
                    return Err(error.into());
                }
                Ok(key)
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => decode_key(&fs::read(path)?),
            Err(error) => {
                key.zeroize();
                Err(error.into())
            }
        }
    }
}

/// Decode a DPAPI-protected key blob into 32 bytes.
fn decode_key(protected: &[u8]) -> Result<[u8; 32], AuditError> {
    let plaintext = Zeroizing::new(
        crate::win32::dpapi_unprotect(protected)
            .map_err(|error| AuditError::Key(error.to_string()))?,
    );
    let mut key = [0u8; 32];
    if plaintext.len() != key.len() {
        return Err(AuditError::Key(format!(
            "audit key must be 32 bytes, got {}",
            plaintext.len()
        )));
    }
    key.copy_from_slice(&plaintext);
    Ok(key)
}

/// Chain state gathered while streaming every record.
struct ChainState {
    records: u64,
    last: Option<(u64, [u8; 32])>,
    expected_seq: u64,
    previous_mac: [u8; 32],
}

impl ChainState {
    fn new() -> Self {
        Self {
            records: 0,
            last: None,
            expected_seq: 1,
            previous_mac: [0u8; 32],
        }
    }
}

/// Truncate an incomplete trailing record in the active segment.
///
/// Only the active segment can end in a torn line: a crash during
/// [`AuditLog::append`] may persist part of a record without its terminating
/// newline. The incomplete tail is dropped and the file is synced before
/// verification. This cannot hide real truncation: removing whole records
/// still leaves the head checkpoint ahead of the chain, and a malformed record
/// anywhere before the tail is still an error.
///
/// The caller passes the exclusively locked handle, so the repair cannot race
/// another writer.
fn repair_incomplete_tail(file: &mut File) -> Result<(), AuditError> {
    let length = file.metadata()?.len();
    if length == 0 {
        return Ok(());
    }

    // Scan backwards in bounded chunks for the last record terminator.
    const CHUNK: usize = 64 * 1024;
    let mut end = length;
    let mut last_newline: Option<u64> = None;
    while end > 0 {
        let start = end.saturating_sub(CHUNK as u64);
        let span = usize::try_from(end - start).map_err(|_| {
            AuditError::InvalidRecord("audit segment offset does not fit in memory".to_owned())
        })?;
        let mut chunk = vec![0u8; span];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut chunk)?;
        if let Some(index) = chunk.iter().rposition(|byte| *byte == b'\n') {
            last_newline = Some(start + index as u64);
            break;
        }
        end = start;
    }

    // No terminator at all means the whole file is one torn record.
    let keep = last_newline.map_or(0, |offset| offset.saturating_add(1));
    if keep < length {
        file.set_len(keep)?;
        file.sync_all()?;
    }
    file.seek(SeekFrom::End(0))?;
    Ok(())
}

/// Read one record line, bounded by [`MAX_RECORD_BYTES`].
///
/// Returns `false` at end of input. Reading at most `MAX_RECORD_BYTES + 1`
/// bytes means a hostile or corrupt file cannot make the reader buffer an
/// arbitrarily long line before the size check. The extra byte distinguishes
/// an allowed line (content of at most `MAX_RECORD_BYTES` plus its newline)
/// from an over-long one.
fn read_record_line(reader: &mut dyn BufRead, line: &mut Vec<u8>) -> Result<bool, AuditError> {
    let limit = u64::try_from(MAX_RECORD_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    line.clear();
    let read = (&mut *reader).take(limit).read_until(b'\n', line)?;
    if read == 0 {
        return Ok(false);
    }
    if line.last() != Some(&b'\n') {
        // The writer always terminates a record with a newline, so an
        // unterminated line is an incomplete tail. `open` repairs it; a
        // read-only verify refuses instead of silently accepting it. A line
        // that filled the bounded read is over the limit instead.
        if line.len() > MAX_RECORD_BYTES {
            return Err(AuditError::InvalidRecord(format!(
                "audit record exceeds {MAX_RECORD_BYTES} bytes"
            )));
        }
        return Err(AuditError::InvalidRecord(
            "incomplete trailing audit record (open the log to repair it)".to_owned(),
        ));
    }
    while let Some(byte) = line.last() {
        if *byte == b'\n' || *byte == b'\r' {
            line.pop();
        } else {
            break;
        }
    }
    if line.len() > MAX_RECORD_BYTES {
        return Err(AuditError::InvalidRecord(format!(
            "audit record exceeds {MAX_RECORD_BYTES} bytes"
        )));
    }
    Ok(true)
}

/// Verify the records of one segment, extending `state` across segments.
fn verify_segment(
    reader: &mut dyn BufRead,
    key: &[u8; 32],
    state: &mut ChainState,
) -> Result<(), AuditError> {
    let mut line = Vec::new();
    while read_record_line(reader, &mut line)? {
        if line.is_empty() {
            return Err(AuditError::InvalidRecord(
                "empty audit record line".to_owned(),
            ));
        }

        let record = parse_record(&line)?;
        if record.seq != state.expected_seq {
            return Err(AuditError::BrokenChain(state.expected_seq));
        }
        if !constant_time_eq(&record.prev_mac, &state.previous_mac) {
            return Err(AuditError::BrokenChain(record.seq));
        }
        let recomputed = compute_mac(
            key,
            record.seq,
            record.timestamp,
            &record.event,
            &record.details,
            &record.prev_mac,
        )?;
        if !constant_time_eq(&recomputed, &record.mac) {
            return Err(AuditError::BrokenChain(record.seq));
        }

        state.previous_mac = record.mac;
        state.last = Some((record.seq, record.mac));
        state.records = state.records.saturating_add(1);
        state.expected_seq = record
            .seq
            .checked_add(1)
            .ok_or_else(|| AuditError::InvalidRecord("audit sequence overflow".to_owned()))?;
    }
    Ok(())
}

/// Verify every segment in order and compare the tail with the head.
///
/// `active` is the already-open (and, by [`AuditLog::open`], exclusively
/// locked) active segment handle. When it is `Some`, the active file is read
/// through that handle because an exclusive lock forbids opening it again.
fn verify_chain(
    dir: &Path,
    key: &[u8; 32],
    active: Option<&File>,
) -> Result<ChainState, AuditError> {
    let mut state = ChainState::new();
    let active_path = dir.join(ACTIVE_FILE);

    for path in segment_paths(dir)? {
        if let Some(file) = active.filter(|_| path == active_path) {
            let mut handle = file;
            handle.seek(SeekFrom::Start(0))?;
            let mut reader = BufReader::new(handle);
            verify_segment(&mut reader, key, &mut state)?;
        } else {
            let mut reader = BufReader::new(File::open(&path)?);
            verify_segment(&mut reader, key, &mut state)?;
        }
    }

    let head = read_head(dir)?;
    match (head, state.last) {
        (None, None) => {}
        (None, Some((seq, _))) => return Err(AuditError::BrokenChain(seq)),
        (Some(head), None) => {
            if head.seq != 0 {
                return Err(AuditError::BrokenChain(head.seq));
            }
        }
        (Some(head), Some((seq, mac))) => {
            if head.seq > seq {
                // Records after the checkpoint are missing: truncation.
                return Err(AuditError::BrokenChain(seq.saturating_add(1)));
            }
            if head.seq == seq && !constant_time_eq(&head.mac, &mac) {
                return Err(AuditError::BrokenChain(seq));
            }
            // head.seq < seq means the checkpoint lags behind (a crash
            // between the record and its checkpoint); the MAC chain proves
            // the extra records are authentic, so it is accepted and
            // repaired on open.
        }
    }

    Ok(state)
}

/// Head checkpoint.
#[derive(Debug, Clone, Copy)]
struct Head {
    seq: u64,
    mac: [u8; 32],
}

/// On-disk head checkpoint shape.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadWire {
    seq: u64,
    mac: String,
}

/// Read and validate the head checkpoint, if it exists.
fn read_head(dir: &Path) -> Result<Option<Head>, AuditError> {
    let bytes = match fs::read(dir.join(HEAD_FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let wire: HeadWire = serde_json::from_slice(&bytes).map_err(|error| {
        AuditError::InvalidRecord(format!("invalid audit head checkpoint: {error}"))
    })?;
    let mac = hex_decode(&wire.mac).ok_or_else(|| {
        AuditError::InvalidRecord("audit head checkpoint mac is not 64 hex characters".to_owned())
    })?;
    Ok(Some(Head { seq: wire.seq, mac }))
}

/// Unique temporary file name for a head checkpoint replacement.
///
/// The process id separates processes and the atomic counter separates writes
/// within one process, so a peer can never rename away a temp file that is
/// still being written.
fn head_temp_name() -> String {
    let counter = HEAD_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{HEAD_TEMP_PREFIX}.{}.{counter}.tmp", std::process::id())
}

/// Write the head checkpoint durably (temp file, fsync, atomic replace).
fn write_head(dir: &Path, seq: u64, mac: &[u8; 32]) -> Result<(), AuditError> {
    let wire = HeadWire {
        seq,
        mac: hex_encode(mac),
    };
    let mut bytes = serde_json::to_vec(&wire)?;
    bytes.push(b'\n');

    let temp = dir.join(head_temp_name());
    let result = (|| {
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        replace_file(&temp, &dir.join(HEAD_FILE))
    })();
    if result.is_err() {
        // Never leave a stray temp file behind on failure.
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Open the active segment for writing while taking the writer lock.
///
/// On Windows the handle is opened with `share_mode(0)`: no other process or
/// thread can open the file for any access until the handle is dropped, which
/// enforces one writer per audit directory. Read and write access (rather than
/// append-only, which denies `SetEndOfFile`) lets the same handle repair a torn
/// tail, be read back during verification, and seek to the end before each
/// append. Because the lock excludes every other writer, seek-then-write is
/// equivalent to an atomic append.
///
/// On non-Windows platforms std has no equivalent exclusive-open flag, so no
/// lock is taken there. Callers must not run two writers on the same directory
/// on those platforms.
fn open_locked(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.share_mode(0);
    }
    options.open(path)
}

/// Whether an open error is Windows' "file is in use" sharing violation.
fn is_sharing_violation(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION.
        matches!(error.raw_os_error(), Some(32) | Some(33))
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

/// Rename `from` onto `to`, replacing `to` if the platform requires it.
fn replace_file(from: &Path, to: &Path) -> Result<(), AuditError> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            fs::remove_file(to)?;
            fs::rename(from, to)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// Sequence number of the first record in the locked active segment.
fn first_sequence(file: &mut File) -> Result<Option<u64>, AuditError> {
    file.seek(SeekFrom::Start(0))?;
    let result = {
        let mut reader = BufReader::new(&mut *file);
        let mut line = Vec::new();
        if !read_record_line(&mut reader, &mut line)? {
            Ok(None)
        } else {
            Ok(Some(parse_record(&line)?.sequence()))
        }
    };
    // Leave the handle positioned at the end for the next append.
    file.seek(SeekFrom::End(0))?;
    result
}

/// All segment paths in chain order: rotated segments by first sequence, then
/// the active segment.
fn segment_paths(dir: &Path) -> Result<Vec<PathBuf>, AuditError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };

    let mut closed: Vec<(u64, PathBuf)> = Vec::new();
    let mut active: Option<PathBuf> = None;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name == ACTIVE_FILE {
            active = Some(entry.path());
            continue;
        }
        if let Some((first, _last)) = parse_segment_name(name) {
            closed.push((first, entry.path()));
        }
    }

    closed.sort_by_key(|(first, _)| *first);
    for pair in closed.windows(2) {
        if let [left, right] = pair {
            if left.0 == right.0 {
                return Err(AuditError::InvalidRecord(format!(
                    "duplicate audit segment for sequence {}",
                    left.0
                )));
            }
        }
    }

    let mut paths: Vec<PathBuf> = closed.into_iter().map(|(_, path)| path).collect();
    if let Some(active) = active {
        paths.push(active);
    }
    Ok(paths)
}

/// Parse `audit-<first>-<last>.jsonl` into its sequence range.
fn parse_segment_name(name: &str) -> Option<(u64, u64)> {
    let middle = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    let (first, last) = middle.split_once('-')?;
    Some((first.parse::<u64>().ok()?, last.parse::<u64>().ok()?))
}

/// Build the range name of a rotated segment.
fn segment_file_name(first: u64, last: u64) -> String {
    format!("{SEGMENT_PREFIX}{first:020}-{last:020}{SEGMENT_SUFFIX}")
}

/// Current time as seconds since the Unix epoch (UTC).
fn unix_timestamp() -> Result<u64, AuditError> {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => Ok(duration.as_secs()),
        Err(_) => Err(AuditError::Io(std::io::Error::other(
            "system clock is before the Unix epoch",
        ))),
    }
}

/// Compute the MAC of one record.
fn compute_mac(
    key: &[u8; 32],
    seq: u64,
    timestamp: u64,
    event: &str,
    details: &serde_json::Value,
    prev_mac: &[u8; 32],
) -> Result<[u8; 32], AuditError> {
    let canonical = canonical_bytes(seq, timestamp, event, details, prev_mac)?;
    Ok(hmac_sha256(key, &canonical))
}

/// The exact byte string that is MAC'd. See the module documentation.
fn canonical_bytes(
    seq: u64,
    timestamp: u64,
    event: &str,
    details: &serde_json::Value,
    prev_mac: &[u8; 32],
) -> Result<Vec<u8>, AuditError> {
    if event.chars().any(|c| c == '\n' || c == '\r') {
        return Err(AuditError::InvalidRecord(
            "audit event kind contains a line break".to_owned(),
        ));
    }
    let details_json = serde_json::to_string(details)?;
    let mut out =
        Vec::with_capacity(MAC_DOMAIN.len() + 20 + 20 + event.len() + details_json.len() + 64);
    out.extend_from_slice(MAC_DOMAIN);
    out.extend_from_slice(seq.to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(timestamp.to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(event.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(details_json.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(hex_encode(prev_mac).as_bytes());
    Ok(out)
}

/// Compare two MACs without an early exit.
fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Lowercase hex encoding.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        if let Some(high) = HEX.get(usize::from(byte >> 4)) {
            out.push(char::from(*high));
        }
        if let Some(low) = HEX.get(usize::from(byte & 0x0f)) {
            out.push(char::from(*low));
        }
    }
    out
}

/// Decode exactly 32 bytes of hex.
fn hex_decode(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        *byte = (high << 4) | low;
    }
    Some(out)
}

/// Value of one hex digit.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

// --- SHA-256 / HMAC-SHA256 -------------------------------------------------

/// SHA-256 of `data` (used by the crypto vector tests).
#[cfg(test)]
fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(data).into()
}

/// HMAC-SHA256 with a 32-byte key.
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    use hmac::{KeyInit as _, Mac as _};

    // HMAC accepts keys of any length, but KeyInit takes a fixed block-sized
    // key, so the 32-byte key is zero-padded to SHA-256's 64-byte block size.
    let mut block = [0u8; 64];
    if let Some(target) = block.get_mut(..key.len()) {
        target.copy_from_slice(key);
    }
    let mut mac = hmac::Hmac::<sha2::Sha256>::new(&block.into());
    mac.update(message);
    mac.finalize().into_bytes().into()
}
#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key() -> [u8; 32] {
        [0x42; 32]
    }

    fn quarantine_event(index: u64) -> AuditEvent {
        AuditEvent::Quarantined {
            item_id: format!("item-{index}"),
            original_path: format!("C:\\tmp\\file-{index}.exe"),
            sha256: "ab".repeat(32),
        }
    }

    fn active_path(dir: &Path) -> PathBuf {
        dir.join(ACTIVE_FILE)
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_matches_known_vector() {
        // Independent vector: .NET HMACSHA256 with a 32-byte 0x0b key over
        // "Hi There".
        let key = [0x0b; 32];
        assert_eq!(
            hex_encode(&hmac_sha256(&key, b"Hi There")),
            "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
        );
    }

    #[test]
    fn empty_directory_verifies() {
        let dir = tempfile::tempdir().expect("temp dir");
        let verification = AuditLog::verify(dir.path(), &sample_key()).expect("empty log verifies");
        assert_eq!(
            verification,
            AuditVerification {
                records: 0,
                last_sequence: 0
            }
        );
    }

    #[test]
    fn append_and_verify_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            assert_eq!(log.append(&quarantine_event(1)).expect("append"), 1);
            assert_eq!(log.append(&quarantine_event(2)).expect("append"), 2);
        }
        let verification = AuditLog::verify(dir.path(), &key).expect("verify");
        assert_eq!(verification.records, 2);
        assert_eq!(verification.last_sequence, 2);
    }

    #[test]
    fn reopen_continues_the_chain() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
        }
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("reopen log");
            assert_eq!(log.append(&quarantine_event(2)).expect("append"), 2);
        }
        let verification = AuditLog::verify(dir.path(), &key).expect("verify");
        assert_eq!(verification.records, 2);
        assert_eq!(verification.last_sequence, 2);
    }

    #[test]
    fn a_second_writer_cannot_open_the_same_log() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        let mut first = AuditLog::open(dir.path(), &key).expect("first writer");
        first.append(&quarantine_event(1)).expect("append");

        // The exclusive handle applies per handle, not per process, so even a
        // second open in this same process is refused on Windows.
        #[cfg(windows)]
        {
            let second = AuditLog::open(dir.path(), &key);
            assert!(
                matches!(second, Err(AuditError::Locked(_))),
                "a second writer must be refused, got {second:?}"
            );
        }

        // The refused peer cannot have disturbed the first writer.
        first.append(&quarantine_event(2)).expect("append");
        drop(first);

        // Once the writer is gone the chain is intact and verifiable.
        let verification = AuditLog::verify(dir.path(), &key).expect("verify");
        assert_eq!(verification.records, 2);
        assert_eq!(verification.last_sequence, 2);

        // ...and a new writer can take the lock and continue the chain.
        let mut third = AuditLog::open(dir.path(), &key).expect("reopen after release");
        assert_eq!(third.append(&quarantine_event(3)).expect("append"), 3);
    }

    #[test]
    fn append_and_verify_round_trip_across_rotation() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            // A small limit forces many rotations.
            let mut log = AuditLog::open_inner(dir.path(), &key, 300).expect("open log");
            for index in 0..12 {
                assert_eq!(
                    log.append(&quarantine_event(index)).expect("append"),
                    index + 1
                );
            }
        }
        let verification = AuditLog::verify(dir.path(), &key).expect("verify");
        assert_eq!(verification.records, 12);
        assert_eq!(verification.last_sequence, 12);

        let rotated = fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
            .filter(|name| parse_segment_name(name).is_some())
            .count();
        assert!(rotated >= 2, "expected rotated segments, got {rotated}");
    }

    #[test]
    fn tampered_byte_is_detected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
            log.append(&quarantine_event(2)).expect("append");
        }

        let path = active_path(dir.path());
        let mut bytes = fs::read(&path).expect("read segment");
        let marker = b"\"mac\":\"";
        let position = bytes
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("mac field");
        let index = position + marker.len();
        bytes[index] = if bytes[index] == b'0' { b'1' } else { b'0' };
        fs::write(&path, &bytes).expect("write segment");

        assert!(matches!(
            AuditLog::verify(dir.path(), &key),
            Err(AuditError::BrokenChain(_))
        ));
    }

    #[test]
    fn deleted_last_record_is_detected_by_the_head() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
            log.append(&quarantine_event(2)).expect("append");
        }

        let path = active_path(dir.path());
        let bytes = fs::read(&path).expect("read segment");
        let newlines: Vec<usize> = bytes
            .iter()
            .enumerate()
            .filter_map(|(index, byte)| (*byte == b'\n').then_some(index))
            .collect();
        assert_eq!(newlines.len(), 2);
        let cut = newlines[0] + 1;
        fs::write(&path, &bytes[..cut]).expect("truncate segment");

        assert!(matches!(
            AuditLog::verify(dir.path(), &key),
            Err(AuditError::BrokenChain(2))
        ));
    }

    #[test]
    fn wrong_key_is_detected() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let mut log = AuditLog::open(dir.path(), &sample_key()).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
        }
        assert!(matches!(
            AuditLog::verify(dir.path(), &[0x24; 32]),
            Err(AuditError::BrokenChain(1))
        ));
    }

    #[test]
    fn malformed_line_is_invalid() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
        }
        let path = active_path(dir.path());
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open segment");
        file.write_all(b"this is not json\n").expect("write junk");
        file.sync_all().expect("sync");
        // Release the raw handle: `open` takes the exclusive writer lock.
        drop(file);

        assert!(matches!(
            AuditLog::verify(dir.path(), &key),
            Err(AuditError::InvalidRecord(_))
        ));
        // A malformed record in the middle is never repaired by open.
        assert!(matches!(
            AuditLog::open(dir.path(), &key),
            Err(AuditError::InvalidRecord(_))
        ));
    }

    #[test]
    fn append_rejects_records_over_the_limit() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        let mut log = AuditLog::open(dir.path(), &key).expect("open log");
        let oversized = AuditEvent::Quarantined {
            item_id: "item".to_owned(),
            original_path: "x".repeat(MAX_RECORD_BYTES),
            sha256: "ab".repeat(32),
        };

        assert!(matches!(
            log.append(&oversized),
            Err(AuditError::InvalidRecord(_))
        ));
        // Nothing was written or acknowledged.
        assert_eq!(log.next_seq, 1);
        drop(log);
        let verification = AuditLog::verify(dir.path(), &key).expect("verify");
        assert_eq!(verification.records, 0);
    }

    #[test]
    fn torn_tail_is_repaired_on_open() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
        }

        // Simulate a crash during the next append: partial bytes without the
        // terminating newline, and no head checkpoint update.
        let path = active_path(dir.path());
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open segment");
        file.write_all(b"{\"seq\":2,\"timestamp\":")
            .expect("partial write");
        file.sync_all().expect("sync");
        // Release the raw handle: `open` takes the exclusive writer lock.
        drop(file);

        // The read-only verifier refuses the incomplete tail...
        assert!(matches!(
            AuditLog::verify(dir.path(), &key),
            Err(AuditError::InvalidRecord(_))
        ));
        // ...while open repairs it and the chain continues where it stopped.
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open repairs the torn tail");
            assert_eq!(log.append(&quarantine_event(2)).expect("append"), 2);
        }
        let verification = AuditLog::verify(dir.path(), &key).expect("verify");
        assert_eq!(verification.records, 2);
        assert_eq!(verification.last_sequence, 2);
    }

    #[test]
    fn over_long_line_is_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
        }

        // A terminated line larger than the limit. The bounded reader stops
        // after MAX_RECORD_BYTES + 1 bytes instead of buffering all of it.
        let path = active_path(dir.path());
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open segment");
        file.write_all(&vec![b'x'; MAX_RECORD_BYTES + 64])
            .expect("over-long write");
        file.write_all(b"\n").expect("terminator");
        file.sync_all().expect("sync");
        // Release the raw handle: `open` takes the exclusive writer lock.
        drop(file);

        assert!(matches!(
            AuditLog::verify(dir.path(), &key),
            Err(AuditError::InvalidRecord(_))
        ));
        // It is a complete (terminated) line, so open must not repair it away.
        assert!(matches!(
            AuditLog::open(dir.path(), &key),
            Err(AuditError::InvalidRecord(_))
        ));
    }

    #[test]
    fn truncating_a_complete_record_is_not_repaired() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&quarantine_event(1)).expect("append");
            log.append(&quarantine_event(2)).expect("append");
        }

        // Cut into the second record: the tail is incomplete, but the head
        // checkpoint proves a complete record was lost, so open must fail.
        let path = active_path(dir.path());
        let bytes = fs::read(&path).expect("read segment");
        fs::write(&path, &bytes[..bytes.len() - 10]).expect("truncate segment");

        let result = AuditLog::open(dir.path(), &key);
        assert!(
            matches!(&result, Err(AuditError::BrokenChain(2))),
            "unexpected open result: {result:?}"
        );
    }

    #[test]
    fn record_fields_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = sample_key();
        let event = quarantine_event(7);
        {
            let mut log = AuditLog::open(dir.path(), &key).expect("open log");
            log.append(&event).expect("append");
        }

        let bytes = fs::read(active_path(dir.path())).expect("read segment");
        let line = bytes
            .split(|byte| *byte == b'\n')
            .find(|line| !line.is_empty())
            .expect("record line");
        let record = parse_record(line).expect("parse record");
        assert_eq!(record.sequence(), 1);
        assert!(record.timestamp() > 1_600_000_000, "a plausible UTC time");
        assert_eq!(record.event(), event.kind());
        assert_eq!(record.previous_mac(), &[0u8; 32]);
        assert_eq!(record.details(), &event.details().expect("details"));
    }

    #[test]
    fn parse_record_rejects_garbage_without_panicking() {
        assert!(parse_record(b"").is_err());
        assert!(parse_record(b"{").is_err());
        assert!(parse_record(b"{\"seq\":1}").is_err());
        assert!(parse_record(&[0xff, 0xfe, 0x00]).is_err());
    }
}
