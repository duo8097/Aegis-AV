//! Scan cache.
//!
//! The cache workstream owns this module. Only `Complete` results are stored;
//! a clean entry expires after the configured TTL.
//!
//! [`CachedEntry`] deliberately carries no [`ScanStatus`]: the cache stores
//! nothing but complete outcomes. Build entries with
//! [`CachedEntry::from_complete_report`] (which returns `None` for `Partial` or
//! `Skipped` reports), or otherwise guarantee completeness before calling
//! [`ScanCache::store`].
//!
//! Entries are keyed by normalized path plus the file identity from an open
//! handle (volume serial, 128-bit file id, size, last-write time, change time).
//! A changed identity is a miss, so a modified or renamed file is rescanned.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_common::win32::{file_fingerprint, FileFingerprint};
use aegis_common::{Detection, FileReport, ScanStatus, Sha256Digest, Verdict};
use aegis_database::cache::{ScanCacheRecord, StateStore};
use aegis_database::DatabaseError;

use crate::ScanError;

/// Default upper bound on cached rows; the oldest are evicted first.
pub const DEFAULT_MAX_ROWS: u64 = 100_000;

const SECONDS_PER_DAY: i64 = 86_400;

/// Cached result of one complete scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedEntry {
    /// SHA-256 of the file content.
    pub sha256: Sha256Digest,
    /// Verdict of the scan.
    pub verdict: Verdict,
    /// Detections of the scan.
    pub detections: Vec<Detection>,
    /// Version of the signature database used.
    pub signature_db_version: String,
    /// Hash of the non-database engine inputs (rules, engine version).
    pub content_inputs_hash: String,
    /// Unix timestamp of the scan.
    pub scanned_at: i64,
}

impl CachedEntry {
    /// Build a cache entry from a scan report, but only when it is complete.
    ///
    /// Returns `None` for `Partial` and `Skipped` reports (and for a report
    /// without a digest): those outcomes must never be cached, because a later
    /// run would trust "not analyzed" as if it were a result.
    #[must_use]
    pub fn from_complete_report(
        report: &FileReport,
        signature_db_version: String,
        content_inputs_hash: String,
        scanned_at: i64,
    ) -> Option<Self> {
        if report.status != ScanStatus::Complete {
            return None;
        }
        Some(Self {
            sha256: report.sha256?,
            verdict: report.verdict,
            detections: report.detections.clone(),
            signature_db_version,
            content_inputs_hash,
            scanned_at,
        })
    }
}

/// Persistent scan cache backed by the operational database.
#[derive(Debug)]
pub struct ScanCache {
    store: StateStore,
    ttl_days: u64,
    max_rows: u64,
}

impl ScanCache {
    /// Open the cache at `path` with a TTL for clean entries.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the database cannot be opened.
    pub fn open(path: &Path, ttl_days: u64) -> Result<Self, ScanError> {
        Self::open_with_max_rows(path, ttl_days, DEFAULT_MAX_ROWS)
    }

    /// Open the cache with an explicit row bound.
    ///
    /// The bound is enforced after every store: the oldest rows (by
    /// `scanned_at`) are evicted until at most `max_rows` remain. Tests use a
    /// small bound instead of filling [`DEFAULT_MAX_ROWS`] rows.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the database cannot be opened.
    pub fn open_with_max_rows(
        path: &Path,
        ttl_days: u64,
        max_rows: u64,
    ) -> Result<Self, ScanError> {
        Ok(Self {
            store: StateStore::open(path).map_err(cache_error)?,
            ttl_days,
            max_rows,
        })
    }

    /// Look up a still-valid cached entry for `path`.
    ///
    /// The entry is only returned when the stored identity (volume serial,
    /// file id, size, last-write time, change time) matches `fingerprint`, and
    /// - for a `Clean` verdict - the entry is younger than the TTL. Non-clean
    ///   entries are never expired by the TTL; the caller invalidates them
    ///   when the signature database or engine inputs change.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the cache cannot be read.
    pub fn lookup(
        &self,
        path: &Path,
        fingerprint: &FileFingerprint,
    ) -> Result<Option<CachedEntry>, ScanError> {
        // The path stat is only extra validation of the stored identity; a
        // failure means the file is gone or inaccessible, so a miss is safe.
        let Ok(metadata) = std::fs::metadata(path) else {
            return Ok(None);
        };
        let Some(record) = self
            .store
            .lookup_scan(&cache_key(path))
            .map_err(cache_error)?
        else {
            return Ok(None);
        };
        if record.volume_serial != fingerprint.volume_serial
            || record.file_id != fingerprint.file_id
            || record.size != metadata.len()
            || record.last_write_time != fingerprint.last_write_time
            || record.change_time != fingerprint.change_time
        {
            return Ok(None);
        }
        let Some(entry) = entry_from_record(record) else {
            return Ok(None);
        };
        if self.is_expired(&entry) {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    /// Store a completed scan result.
    ///
    /// The file identity is read from `path` itself, so callers that still hold
    /// the scanned file handle should prefer [`ScanCache::store_with_fingerprint`]
    /// to close the window between scanning and caching.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the entry cannot be written. File identities are
    /// Windows-only, so this fails with `Unsupported` elsewhere.
    pub fn store(&mut self, path: &Path, entry: &CachedEntry) -> Result<(), ScanError> {
        let fingerprint = fingerprint_of(path)?;
        self.store_with_fingerprint(path, &fingerprint, entry)
    }

    /// Store a completed scan result under an identity captured while the file
    /// was scanned.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the entry cannot be written.
    pub fn store_with_fingerprint(
        &mut self,
        path: &Path,
        fingerprint: &FileFingerprint,
        entry: &CachedEntry,
    ) -> Result<(), ScanError> {
        let record = ScanCacheRecord {
            path: cache_key(path),
            volume_serial: fingerprint.volume_serial,
            file_id: fingerprint.file_id,
            size: std::fs::metadata(path).map_err(ScanError::Io)?.len(),
            last_write_time: fingerprint.last_write_time,
            change_time: fingerprint.change_time,
            sha256: *entry.sha256.as_bytes(),
            verdict: verdict_str(entry.verdict).to_owned(),
            detections: serialize_detections(&entry.detections)?,
            signature_db_version: entry.signature_db_version.clone(),
            content_inputs_hash: entry.content_inputs_hash.clone(),
            scanned_at: entry.scanned_at,
        };
        self.store.upsert_scan(&record).map_err(cache_error)?;
        self.enforce_bound()
    }

    /// Drop the entry for `path`.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the cache cannot be updated.
    pub fn invalidate(&mut self, path: &Path) -> Result<(), ScanError> {
        self.store
            .delete_scan(&cache_key(path))
            .map_err(cache_error)?;
        Ok(())
    }

    /// Number of cached rows.
    ///
    /// # Errors
    /// Returns [`ScanError`] if the cache cannot be read.
    pub fn count(&self) -> Result<u64, ScanError> {
        self.store.count_scans().map_err(cache_error)
    }

    /// Evict the oldest rows beyond [`ScanCache::max_rows`].
    fn enforce_bound(&self) -> Result<(), ScanError> {
        self.store
            .evict_oldest_scans(self.max_rows)
            .map_err(cache_error)?;
        Ok(())
    }

    /// Whether a `Clean` entry is older than the TTL.
    ///
    /// Non-clean verdicts never expire by time. If the clock cannot be read,
    /// clean entries are treated as expired (rescanning is always safe). A
    /// `scanned_at` in the future (clock skew or a crafted row) is also
    /// treated as expired: `now - scanned_at` would otherwise be negative and
    /// the entry would never expire.
    fn is_expired(&self, entry: &CachedEntry) -> bool {
        if entry.verdict != Verdict::Clean {
            return false;
        }
        let Some(now) = now_unix() else {
            return true;
        };
        if entry.scanned_at > now {
            return true;
        }
        let ttl_seconds = i64::try_from(self.ttl_days)
            .map(|days| days.saturating_mul(SECONDS_PER_DAY))
            .unwrap_or(i64::MAX);
        now.saturating_sub(entry.scanned_at) > ttl_seconds
    }
}

/// Open `path` and read its identity from the handle.
fn fingerprint_of(path: &Path) -> Result<FileFingerprint, ScanError> {
    let file = std::fs::File::open(path).map_err(ScanError::Io)?;
    file_fingerprint(&file).map_err(ScanError::Io)
}

/// Normalized cache key for `path`.
///
/// The path is made absolute lexically (no symlink resolution, no disk access)
/// and lowercased on Windows, where paths are case-insensitive. A lossy
/// conversion or a case collision can only merge keys, never return a wrong
/// entry: the file identity is checked on every lookup.
fn cache_key(path: &Path) -> String {
    let absolute: PathBuf = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let text = absolute.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        text.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        text
    }
}

fn entry_from_record(record: ScanCacheRecord) -> Option<CachedEntry> {
    let verdict = verdict_from_str(&record.verdict)?;
    let detections: Vec<Detection> = serde_json::from_str(&record.detections).ok()?;
    Some(CachedEntry {
        sha256: Sha256Digest::from_bytes(record.sha256),
        verdict,
        detections,
        signature_db_version: record.signature_db_version,
        content_inputs_hash: record.content_inputs_hash,
        scanned_at: record.scanned_at,
    })
}

fn serialize_detections(detections: &[Detection]) -> Result<String, ScanError> {
    serde_json::to_string(detections).map_err(|error| {
        ScanError::Io(std::io::Error::other(format!(
            "scan cache: cannot serialize detections: {error}"
        )))
    })
}

fn verdict_str(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Clean => "clean",
        Verdict::Suspicious => "suspicious",
        Verdict::Malicious => "malicious",
        Verdict::Unknown => "unknown",
    }
}

fn verdict_from_str(value: &str) -> Option<Verdict> {
    match value {
        "clean" => Some(Verdict::Clean),
        "suspicious" => Some(Verdict::Suspicious),
        "malicious" => Some(Verdict::Malicious),
        "unknown" => Some(Verdict::Unknown),
        _ => None,
    }
}

fn now_unix() -> Option<i64> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(seconds).ok()
}

/// Map a database error into [`ScanError`].
///
/// `ScanError` is owned by the scan core and has no database variant, so the
/// message is preserved inside an I/O error instead of being dropped.
fn cache_error(error: DatabaseError) -> ScanError {
    ScanError::Io(std::io::Error::other(format!("scan cache: {error}")))
}

#[cfg(test)]
mod tests {
    use aegis_common::{Confidence, DetectionSource, Severity};
    use tempfile::TempDir;

    use super::*;

    fn tempdir() -> TempDir {
        tempfile::tempdir().expect("temporary directory should be created")
    }

    fn file(dir: &TempDir, name: &str) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, b"cache test contents").expect("test file should be written");
        path
    }

    fn entry(verdict: Verdict, scanned_at: i64) -> CachedEntry {
        CachedEntry {
            sha256: Sha256Digest::from_bytes([3u8; 32]),
            verdict,
            detections: vec![Detection {
                rule_id: "test:rule".to_owned(),
                name: "Test.Rule".to_owned(),
                severity: Severity::High,
                confidence: Confidence::new(90),
                source: DetectionSource::Hash,
                description: "mock detection".to_owned(),
            }],
            signature_db_version: "db-1".to_owned(),
            content_inputs_hash: "engine-1".to_owned(),
            scanned_at,
        }
    }

    fn synthetic_fingerprint(seed: u8) -> FileFingerprint {
        FileFingerprint {
            volume_serial: u64::from(seed),
            file_id: [seed; 16],
            last_write_time: 10 + u64::from(seed),
            change_time: 20 + u64::from(seed),
        }
    }

    #[cfg(windows)]
    fn real_fingerprint(path: &Path) -> FileFingerprint {
        let file = std::fs::File::open(path).expect("open test file");
        file_fingerprint(&file).expect("file fingerprint")
    }

    /// Write a row behind the cache's back, as a previous run or a tampered
    /// database would.
    fn inject(
        database: &Path,
        file_path: &Path,
        fingerprint: &FileFingerprint,
        entry: &CachedEntry,
    ) {
        let store = StateStore::open(database).expect("open store");
        store
            .upsert_scan(&ScanCacheRecord {
                path: cache_key(file_path),
                volume_serial: fingerprint.volume_serial,
                file_id: fingerprint.file_id,
                size: std::fs::metadata(file_path).expect("metadata").len(),
                last_write_time: fingerprint.last_write_time,
                change_time: fingerprint.change_time,
                sha256: *entry.sha256.as_bytes(),
                verdict: verdict_str(entry.verdict).to_owned(),
                detections: serialize_detections(&entry.detections).expect("serialize"),
                signature_db_version: entry.signature_db_version.clone(),
                content_inputs_hash: entry.content_inputs_hash.clone(),
                scanned_at: entry.scanned_at,
            })
            .expect("inject row");
    }

    #[cfg(windows)]
    #[test]
    fn store_lookup_round_trip() {
        let dir = tempdir();
        let file_path = file(&dir, "sample.bin");
        let database = dir.path().join("state.db");
        let mut cache = ScanCache::open(&database, 7).expect("open cache");
        let entry = entry(Verdict::Clean, now_unix().expect("clock"));
        let fingerprint = real_fingerprint(&file_path);

        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            None
        );
        cache.store(&file_path, &entry).expect("store");
        assert_eq!(cache.count().expect("count"), 1);
        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            Some(entry)
        );

        // Any identity change is a miss.
        let mut changed = fingerprint;
        changed.change_time = changed.change_time.wrapping_add(1);
        assert_eq!(cache.lookup(&file_path, &changed).expect("lookup"), None);

        cache.invalidate(&file_path).expect("invalidate");
        assert_eq!(cache.count().expect("count"), 0);
        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            None
        );
    }

    #[test]
    fn identity_mismatch_is_a_miss() {
        let dir = tempdir();
        let file_path = file(&dir, "sample.bin");
        let database = dir.path().join("state.db");
        let fingerprint = synthetic_fingerprint(1);
        let entry = entry(Verdict::Clean, now_unix().expect("clock"));
        inject(&database, &file_path, &fingerprint, &entry);

        let cache = ScanCache::open(&database, 7).expect("open cache");
        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            Some(entry)
        );

        for changed in [
            FileFingerprint {
                volume_serial: 2,
                ..fingerprint
            },
            FileFingerprint {
                file_id: [2; 16],
                ..fingerprint
            },
            FileFingerprint {
                last_write_time: fingerprint.last_write_time + 1,
                ..fingerprint
            },
            FileFingerprint {
                change_time: fingerprint.change_time + 1,
                ..fingerprint
            },
        ] {
            assert_eq!(cache.lookup(&file_path, &changed).expect("lookup"), None);
        }
    }

    #[test]
    fn clean_entries_expire_after_the_ttl() {
        let dir = tempdir();
        let file_path = file(&dir, "sample.bin");
        let database = dir.path().join("state.db");
        let fingerprint = synthetic_fingerprint(1);
        let now = now_unix().expect("clock");
        let entry = entry(Verdict::Clean, now - 8 * SECONDS_PER_DAY);
        inject(&database, &file_path, &fingerprint, &entry);

        let expired = ScanCache::open(&database, 7).expect("open cache");
        assert_eq!(
            expired.lookup(&file_path, &fingerprint).expect("lookup"),
            None
        );

        let fresh = ScanCache::open(&database, 30).expect("open cache");
        assert_eq!(
            fresh.lookup(&file_path, &fingerprint).expect("lookup"),
            Some(entry)
        );

        // A zero TTL expires every clean entry.
        let zero = ScanCache::open(&database, 0).expect("open cache");
        assert_eq!(zero.lookup(&file_path, &fingerprint).expect("lookup"), None);
    }

    #[test]
    fn clean_entries_from_the_future_expire() {
        let dir = tempdir();
        let file_path = file(&dir, "sample.bin");
        let database = dir.path().join("state.db");
        let fingerprint = synthetic_fingerprint(1);
        let now = now_unix().expect("clock");

        // Clock skew (or a crafted row) must not extend a clean entry's life
        // forever: a future timestamp is treated as expired.
        let future_clean = entry(Verdict::Clean, now + SECONDS_PER_DAY);
        inject(&database, &file_path, &fingerprint, &future_clean);
        let cache = ScanCache::open(&database, 7).expect("open cache");
        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            None,
            "a future scanned_at must not bypass the TTL"
        );

        // Non-clean entries are not TTL-governed, so their timestamp is not
        // interpreted at all.
        let future_malicious = entry(Verdict::Malicious, now + SECONDS_PER_DAY);
        inject(&database, &file_path, &fingerprint, &future_malicious);
        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            Some(future_malicious)
        );
    }

    #[test]
    fn non_clean_entries_do_not_expire() {
        let dir = tempdir();
        let file_path = file(&dir, "sample.bin");
        let database = dir.path().join("state.db");
        let fingerprint = synthetic_fingerprint(1);
        let now = now_unix().expect("clock");

        for verdict in [Verdict::Malicious, Verdict::Suspicious, Verdict::Unknown] {
            let entry = entry(verdict, now - 365 * SECONDS_PER_DAY);
            inject(&database, &file_path, &fingerprint, &entry);
            let cache = ScanCache::open(&database, 7).expect("open cache");
            assert_eq!(
                cache.lookup(&file_path, &fingerprint).expect("lookup"),
                Some(entry),
                "{verdict:?} must not be TTL-expired"
            );
        }
    }

    #[test]
    fn invalidate_removes_the_entry() {
        let dir = tempdir();
        let file_path = file(&dir, "sample.bin");
        let database = dir.path().join("state.db");
        let fingerprint = synthetic_fingerprint(1);
        let entry = entry(Verdict::Malicious, now_unix().expect("clock"));
        inject(&database, &file_path, &fingerprint, &entry);

        let mut cache = ScanCache::open(&database, 7).expect("open cache");
        assert!(cache
            .lookup(&file_path, &fingerprint)
            .expect("lookup")
            .is_some());
        cache.invalidate(&file_path).expect("invalidate");
        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            None
        );
        // Invalidating a missing entry is not an error.
        cache.invalidate(&file_path).expect("invalidate again");
    }

    #[test]
    fn eviction_keeps_the_newest_rows() {
        let dir = tempdir();
        let database = dir.path().join("state.db");
        let cache = ScanCache::open_with_max_rows(&database, 7, 2).expect("open cache");
        let now = now_unix().expect("clock");

        for index in 0..5u8 {
            let file_path = file(&dir, &format!("file-{index}.bin"));
            let fingerprint = synthetic_fingerprint(index);
            let entry = entry(Verdict::Clean, now - i64::from(index));
            inject(&database, &file_path, &fingerprint, &entry);
        }
        assert_eq!(cache.count().expect("count"), 5);

        cache.enforce_bound().expect("enforce bound");
        assert_eq!(cache.count().expect("count"), 2);
        // Newest scanned_at values are 0 and 1, i.e. files 0 and 1.
        for index in 0..2u8 {
            let file_path = dir.path().join(format!("file-{index}.bin"));
            assert!(
                cache
                    .lookup(&file_path, &synthetic_fingerprint(index))
                    .expect("lookup")
                    .is_some(),
                "file {index} must survive"
            );
        }
        for index in 2..5u8 {
            let file_path = dir.path().join(format!("file-{index}.bin"));
            assert_eq!(
                cache
                    .lookup(&file_path, &synthetic_fingerprint(index))
                    .expect("lookup"),
                None,
                "file {index} must be evicted"
            );
        }
    }

    #[test]
    fn corrupt_detections_are_a_miss() {
        let dir = tempdir();
        let file_path = file(&dir, "sample.bin");
        let database = dir.path().join("state.db");
        let fingerprint = synthetic_fingerprint(1);
        {
            let store = StateStore::open(&database).expect("open store");
            store
                .upsert_scan(&ScanCacheRecord {
                    path: cache_key(&file_path),
                    volume_serial: fingerprint.volume_serial,
                    file_id: fingerprint.file_id,
                    size: std::fs::metadata(&file_path).expect("metadata").len(),
                    last_write_time: fingerprint.last_write_time,
                    change_time: fingerprint.change_time,
                    sha256: [1u8; 32],
                    verdict: "clean".to_owned(),
                    detections: "not json".to_owned(),
                    signature_db_version: "db-1".to_owned(),
                    content_inputs_hash: "engine-1".to_owned(),
                    scanned_at: now_unix().expect("clock"),
                })
                .expect("insert corrupt detections");
        }

        let cache = ScanCache::open(&database, 7).expect("open cache");
        assert_eq!(
            cache.lookup(&file_path, &fingerprint).expect("lookup"),
            None
        );
    }

    #[test]
    fn store_of_a_missing_file_is_an_error() {
        let dir = tempdir();
        let database = dir.path().join("state.db");
        let mut cache = ScanCache::open(&database, 7).expect("open cache");
        let entry = entry(Verdict::Clean, now_unix().expect("clock"));
        let error = cache
            .store(&dir.path().join("missing.bin"), &entry)
            .expect_err("missing file");
        assert!(matches!(error, ScanError::Io(_)));
    }

    #[test]
    fn only_complete_reports_become_entries() {
        let report = |status, verdict, sha256| FileReport {
            path: PathBuf::from("C:\\file"),
            sha256,
            size: Some(1),
            status,
            verdict,
            detections: Vec::new(),
            errors: Vec::new(),
        };
        let digest = Some(Sha256Digest::from_bytes([1u8; 32]));

        for status in [ScanStatus::Partial, ScanStatus::Skipped] {
            assert_eq!(
                CachedEntry::from_complete_report(
                    &report(status, Verdict::Unknown, digest),
                    "db".to_owned(),
                    "engine".to_owned(),
                    0,
                ),
                None
            );
        }
        assert_eq!(
            CachedEntry::from_complete_report(
                &report(ScanStatus::Complete, Verdict::Clean, None),
                "db".to_owned(),
                "engine".to_owned(),
                0,
            ),
            None
        );
        let cached = CachedEntry::from_complete_report(
            &report(ScanStatus::Complete, Verdict::Clean, digest),
            "db".to_owned(),
            "engine".to_owned(),
            0,
        )
        .expect("complete reports are cacheable");
        assert_eq!(cached.sha256, Sha256Digest::from_bytes([1u8; 32]));
    }

    #[test]
    fn cache_key_is_absolute_and_case_folded_on_windows() {
        let relative = cache_key(Path::new("some/relative/file.bin"));
        let absolute = cache_key(&std::path::absolute("some/relative/file.bin").expect("absolute"));
        assert_eq!(relative, absolute);
        #[cfg(windows)]
        assert_eq!(absolute, absolute.to_lowercase());
    }
}
