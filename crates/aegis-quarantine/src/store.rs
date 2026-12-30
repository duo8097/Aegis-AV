//! Encrypted quarantine storage.
//!
//! Objects are AES-256-GCM encrypted with per-item keys derived
//! (HKDF-SHA256) from a machine-scope DPAPI master key, stored under opaque
//! names with an integrity hash, and indexed in SQLite. Encryption is
//! defanging, not secrecy: administrators and SYSTEM can decrypt.
//!
//! # Object format
//!
//! Every object is a header followed by independently sealed chunks:
//!
//! ```text
//! offset  size  field
//! 0       8     magic "AEGISQO1"
//! 8       2     version, little endian (currently 1)
//! 10      4     plaintext chunk size, little endian (1 MiB)
//! 14      8     total plaintext size, little endian
//! 22      12    random per-item nonce base
//! 34      ...   chunk 0 ciphertext || 16-byte GCM tag, chunk 1, ...
//! ```
//!
//! The last chunk may be shorter than the chunk size; its length follows from
//! the total size. Trailing bytes after the expected chunks are rejected.
//!
//! # Key and nonce derivation
//!
//! The per-item key is `HKDF-SHA256(master_key, salt = item id (ASCII hex),
//! info = "aegis-quarantine-v1")`. Each item gets a fresh random 96-bit nonce
//! base, and chunk `i` uses `base XOR i` (the index is XORed into the last
//! eight bytes, little endian). XOR with a distinct index is injective, so
//! chunk nonces never repeat within an item, and item keys never repeat
//! across items because the item id is the HKDF salt.
//!
//! The GCM additional data binds the item id, the chunk index and the total
//! plaintext size, so chunks cannot be reordered, spliced between items or
//! truncated without a tag failure. The header is not separately
//! authenticated, but every field either drives the framing or is bound by
//! the AAD, so header tampering also fails a GCM tag.
//!
//! # Audit
//!
//! The audit log is the CLI's job: it records the intent before calling
//! [`QuarantineStore::quarantine`] and the outcome afterwards (ADR-018). This
//! module performs no audit writes itself, so it cannot be used to bypass the
//! fail-closed policy of the CLI call sites.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_common::{Detection, DetectionSource, Sha256Digest};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{ProtectedPaths, QuarantineCandidate, QuarantineError};

/// Directory (below the store root) that holds encrypted objects.
pub const OBJECTS_DIRECTORY: &str = "objects";

/// Plaintext bytes per AES-256-GCM chunk.
pub const CHUNK_SIZE: usize = 1024 * 1024;

/// Largest chunk size accepted from an object header (memory bound).
const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

const OBJECT_MAGIC: [u8; 8] = *b"AEGISQO1";
const OBJECT_VERSION: u16 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 8 + 2 + 4 + 8 + NONCE_LEN;

const HKDF_INFO: &[u8] = b"aegis-quarantine-v1";
const KEY_MAGIC: &[u8; 8] = b"AEGISQK1";
const MASTER_KEY_LEN: usize = 32;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS quarantine_items (
    id TEXT PRIMARY KEY NOT NULL,
    original_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    detections TEXT NOT NULL,
    detection_summary TEXT NOT NULL,
    quarantined_at INTEGER NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS quarantine_items_quarantined_at
    ON quarantine_items (quarantined_at DESC);
";

const SELECT_COLUMNS: &str =
    "id, original_path, sha256, size, detection_summary, quarantined_at, status";

/// Open the metadata database with `synchronous = FULL`.
///
/// `open_state` configures `NORMAL`, which does not fsync the WAL on every
/// commit. A quarantine row (and the object's directory entry) must be
/// durable *before* the original file is deleted: otherwise a power loss
/// right after the delete could lose the metadata and leave the item
/// impossible to restore or purge. `FULL` fsyncs on commit; quarantine is a
/// rare, explicit operation, so the cost does not matter.
macro_rules! state_connection {
    ($path:expr) => {{
        let connection = aegis_database::cache::open_state($path)?;
        connection
            .execute_batch("PRAGMA synchronous = FULL;")
            .map_err(map_sqlite)?;
        connection
    }};
}

/// State of a quarantined item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineStatus {
    /// Still stored in quarantine.
    Active,
    /// Restored to disk.
    Restored,
    /// Deleted after explicit purge.
    Purged,
}

/// Metadata of one quarantined item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineItem {
    /// Opaque item id.
    pub id: String,
    /// Path the file came from.
    pub original_path: PathBuf,
    /// SHA-256 of the content.
    pub sha256: Sha256Digest,
    /// Size in bytes.
    pub size: u64,
    /// Unix timestamp of quarantine.
    pub quarantined_at: i64,
    /// Current state.
    pub status: QuarantineStatus,
    /// Human-readable detection summary.
    pub detection_summary: String,
}

/// Header of an encrypted quarantine object.
///
/// Parsing is a pure function over untrusted bytes: it is exercised by the
/// `quarantine_metadata` fuzz target and never panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectHeader {
    /// Plaintext bytes per chunk.
    pub chunk_size: u32,
    /// Total plaintext size.
    pub total_size: u64,
    /// Random per-item nonce base; chunk `i` uses `base XOR i`.
    pub nonce_base: [u8; NONCE_LEN],
}

impl ObjectHeader {
    /// Parse and validate an object header.
    ///
    /// # Errors
    /// Returns [`QuarantineError::Integrity`] for truncated or malformed
    /// headers, including an unknown version or an out-of-range chunk size.
    pub fn parse(bytes: &[u8]) -> Result<Self, QuarantineError> {
        let magic = bytes
            .get(..OBJECT_MAGIC.len())
            .ok_or_else(|| malformed_header("truncated magic"))?;
        if magic != OBJECT_MAGIC.as_slice() {
            return Err(malformed_header("bad magic"));
        }
        let version = read_u16_at(bytes, 8)?;
        if version != OBJECT_VERSION {
            return Err(malformed_header("unsupported version"));
        }
        let chunk_size = read_u32_at(bytes, 10)?;
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(malformed_header("chunk size out of range"));
        }
        let total_size = read_u64_at(bytes, 14)?;
        let nonce_base: [u8; NONCE_LEN] = bytes
            .get(22..22 + NONCE_LEN)
            .ok_or_else(|| malformed_header("truncated nonce"))?
            .try_into()
            .map_err(|_| malformed_header("truncated nonce"))?;
        Ok(Self {
            chunk_size,
            total_size,
            nonce_base,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_LEN);
        bytes.extend_from_slice(&OBJECT_MAGIC);
        bytes.extend_from_slice(&OBJECT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&self.chunk_size.to_le_bytes());
        bytes.extend_from_slice(&self.total_size.to_le_bytes());
        bytes.extend_from_slice(&self.nonce_base);
        bytes
    }
}

fn malformed_header(reason: &str) -> QuarantineError {
    QuarantineError::Integrity(format!("invalid quarantine object header: {reason}"))
}

fn read_u16_at(bytes: &[u8], offset: usize) -> Result<u16, QuarantineError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| malformed_header("offset overflow"))?;
    let array: [u8; 2] = bytes
        .get(offset..end)
        .ok_or_else(|| malformed_header("truncated"))?
        .try_into()
        .map_err(|_| malformed_header("truncated"))?;
    Ok(u16::from_le_bytes(array))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Result<u32, QuarantineError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| malformed_header("offset overflow"))?;
    let array: [u8; 4] = bytes
        .get(offset..end)
        .ok_or_else(|| malformed_header("truncated"))?
        .try_into()
        .map_err(|_| malformed_header("truncated"))?;
    Ok(u32::from_le_bytes(array))
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Result<u64, QuarantineError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| malformed_header("offset overflow"))?;
    let array: [u8; 8] = bytes
        .get(offset..end)
        .ok_or_else(|| malformed_header("truncated"))?
        .try_into()
        .map_err(|_| malformed_header("truncated"))?;
    Ok(u64::from_le_bytes(array))
}

/// Encrypted, integrity-checked quarantine store.
pub struct QuarantineStore {
    root: PathBuf,
    state_db: PathBuf,
    master_key: [u8; MASTER_KEY_LEN],
}

impl fmt::Debug for QuarantineStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuarantineStore")
            .field("root", &self.root)
            .field("state_db", &self.state_db)
            .field("master_key", &"<redacted>")
            .finish()
    }
}

impl Drop for QuarantineStore {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl QuarantineStore {
    /// Open (or create) the store under `root`, indexing metadata in
    /// `state_db`, with a 32-byte master key.
    ///
    /// Directory ACL verification is the caller's responsibility (the CLI
    /// performs it before opening).
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the directories cannot be created or the
    /// state database cannot be opened or initialized.
    pub fn open(
        root: &Path,
        state_db: &Path,
        master_key: [u8; MASTER_KEY_LEN],
    ) -> Result<Self, QuarantineError> {
        fs::create_dir_all(root.join(OBJECTS_DIRECTORY))?;
        if let Some(parent) = state_db.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let connection = state_connection!(state_db);
        connection.execute_batch(SCHEMA).map_err(map_sqlite)?;

        let store = Self {
            root: root.to_path_buf(),
            state_db: state_db.to_path_buf(),
            master_key,
        };
        store.reconcile_orphan_objects()?;
        Ok(store)
    }

    /// Remove objects a crashed capture left behind.
    ///
    /// A capture publishes the object durably *before* it writes the index
    /// row, so a crash in between can leave an `<id>.bin` without a row (and
    /// an interrupted capture always leaves `<id>.tmp`). Neither can ever be
    /// listed, restored or purged, so both are deleted at open instead of
    /// accumulating as ciphertext nobody can act on. A row whose object is
    /// missing is deliberately left alone: dropping the metadata would erase
    /// the record of a real detection, so the item stays listed and fails
    /// honestly the moment it is used.
    ///
    /// Deletion is gated on [`ORPHAN_GRACE_PERIOD`]: a file that has been
    /// written too recently may belong to a capture that is running *right
    /// now* in another process — its `<id>.tmp` during the write, its
    /// `<id>.bin` in the publish window between the durable rename and the
    /// index insert — and must not be read as crash leftovers. Such a file
    /// survives this open and is removed by the first open after the grace
    /// period. A file whose age cannot be determined is kept as well: an
    /// inert leftover is harmless, a deleted live object is not.
    fn reconcile_orphan_objects(&self) -> Result<(), QuarantineError> {
        let entries = match fs::read_dir(self.objects_dir()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let connection = state_connection!(&self.state_db);
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let orphan = if name.ends_with(".tmp") {
                // Never indexed: inert ciphertext from an interrupted capture.
                true
            } else if let Some(id) = name.strip_suffix(".bin") {
                let rows: i64 = connection
                    .query_row(
                        "SELECT COUNT(*) FROM quarantine_items WHERE id = ?1",
                        [id],
                        |row| row.get(0),
                    )
                    .map_err(map_sqlite)?;
                rows == 0
            } else {
                false
            };
            let mature = entry
                .metadata()
                .ok()
                .and_then(|metadata| metadata.modified().ok())
                .and_then(|mtime| mtime.elapsed().ok())
                .is_some_and(|age| age >= ORPHAN_GRACE_PERIOD);
            if orphan && mature {
                // Best effort: an undeletable orphan is inert ciphertext and
                // is reported by the next capture's directory checks.
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }

    /// Load the DPAPI-protected master key at `key_path`, creating it if
    /// missing.
    ///
    /// The file contains an 8-byte `AEGISQK1` magic followed by the
    /// machine-scope DPAPI blob. Directory and file ACLs are the CLI's
    /// responsibility. Tests use [`QuarantineStore::open`] with a raw key and
    /// never touch DPAPI.
    ///
    /// # Errors
    /// Returns [`QuarantineError::Crypto`] if the file is malformed, DPAPI
    /// fails, or the recovered key has the wrong length, and
    /// [`QuarantineError::Io`] if the file cannot be read or written.
    pub fn load_or_create_master_key(
        key_path: &Path,
    ) -> Result<[u8; MASTER_KEY_LEN], QuarantineError> {
        if key_path.exists() {
            let contents = fs::read(key_path)?;
            let blob = contents.strip_prefix(KEY_MAGIC.as_slice()).ok_or_else(|| {
                QuarantineError::Crypto(format!(
                    "{} is not an Aegis quarantine key file",
                    key_path.display()
                ))
            })?;
            let mut plaintext = aegis_common::win32::dpapi_unprotect(blob).map_err(|error| {
                QuarantineError::Crypto(format!("cannot unprotect {}: {error}", key_path.display()))
            })?;
            if plaintext.len() != MASTER_KEY_LEN {
                plaintext.zeroize();
                return Err(QuarantineError::Crypto(format!(
                    "{} holds an invalid key length",
                    key_path.display()
                )));
            }
            let mut key = [0u8; MASTER_KEY_LEN];
            key.copy_from_slice(&plaintext);
            plaintext.zeroize();
            return Ok(key);
        }

        let mut key = [0u8; MASTER_KEY_LEN];
        rand::rng().fill_bytes(&mut key);
        let protected = aegis_common::win32::dpapi_protect(&key).map_err(|error| {
            QuarantineError::Crypto(format!("cannot protect the master key: {error}"))
        })?;
        let mut contents = Vec::with_capacity(KEY_MAGIC.len() + protected.len());
        contents.extend_from_slice(KEY_MAGIC);
        contents.extend_from_slice(&protected);
        if let Some(parent) = key_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // `create_new` refuses to clobber a key created concurrently.
        let opened = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(key_path);
        match opened {
            Ok(mut file) => {
                file.write_all(&contents)?;
                file.sync_all()?;
                Ok(key)
            }
            // Another process won the race: load the key it published.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Self::load_or_create_master_key(key_path)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Quarantine a candidate and return its item id.
    ///
    /// The file is opened by handle without following reparse points, its
    /// exact bytes are re-hashed and must match the detection digest, the
    /// object is encrypted, fsynced and decrypt-verified, then published
    /// durably under its final name, then indexed — and only then is the
    /// original marked for deletion through the handle, after the pinned
    /// identity, hard-link count and last-write time are re-checked. A crash
    /// at any point either leaves no trace or leaves an object a later open
    /// reconciles away; a refused re-check rolls the row and object back and
    /// keeps the original. Locks are never broken and processes are never
    /// killed.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the file changed since detection, has
    /// more than one hard link, is locked/running, cannot be read or written,
    /// or is a protected path.
    pub fn quarantine(
        &mut self,
        candidate: &QuarantineCandidate,
        protected: &ProtectedPaths,
    ) -> Result<String, QuarantineError> {
        let original_path = candidate.original_path().to_path_buf();
        if !original_path.is_absolute() {
            return Err(QuarantineError::InvalidPath(format!(
                "{} is not an absolute path",
                original_path.display()
            )));
        }
        if protected.is_protected(&original_path) {
            return Err(QuarantineError::ProtectedPath(original_path));
        }
        let original_text = original_path
            .to_str()
            .ok_or_else(|| {
                QuarantineError::InvalidPath(format!(
                    "{} is not valid Unicode",
                    original_path.display()
                ))
            })?
            .to_owned();
        let detections_json = serde_json::to_string(candidate.detections()).map_err(|error| {
            QuarantineError::Database(aegis_database::DatabaseError::Invalid(format!(
                "cannot encode detections: {error}"
            )))
        })?;

        let mut source =
            aegis_common::win32::open_for_quarantine(&original_path).map_err(|error| {
                QuarantineError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "cannot open {} for quarantine (is it locked or running?): {error}",
                        original_path.display()
                    ),
                ))
            })?;

        let metadata = source.metadata()?;
        if !metadata.is_file() {
            return Err(QuarantineError::InvalidPath(format!(
                "{} is not a regular file",
                original_path.display()
            )));
        }
        // Re-check protection on the path the opened handle really refers to:
        // a junction swapped in after the lexical check must not redirect the
        // capture into a protected location.
        let final_path = aegis_common::win32::final_path(&source).map_err(|error| {
            QuarantineError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "cannot resolve the final path of {}: {error}",
                    original_path.display()
                ),
            ))
        })?;
        if protected.is_protected(&final_path) {
            return Err(QuarantineError::ProtectedPath(final_path));
        }
        let total_size = metadata.len();

        // Pin the object being quarantined, all through the open handle so a
        // path swapped in the meantime cannot answer for another object: the
        // identity, the hard-link count (a second name would survive the
        // delete) and the last-write time (an in-place write after the digest
        // check would change it) are re-checked right before the delete.
        let pinned_fingerprint =
            aegis_common::win32::file_fingerprint(&source).map_err(|error| {
                QuarantineError::Io(std::io::Error::new(
                    error.kind(),
                    format!("cannot identify {}: {error}", original_path.display()),
                ))
            })?;
        let pinned_links =
            aegis_common::win32::handle_hard_link_count(&source).map_err(|error| {
                QuarantineError::Io(std::io::Error::new(
                    error.kind(),
                    format!(
                        "cannot count the hard links of {}: {error}",
                        original_path.display()
                    ),
                ))
            })?;
        if pinned_links > 1 {
            return Err(QuarantineError::NotEligible(format!(
                "{} has {pinned_links} hard links; quarantining it would leave another name for the detected bytes",
                original_path.display()
            )));
        }
        let pinned_modified = metadata.modified().map_err(QuarantineError::Io)?;

        let id = random_id();
        let key = item_key(&self.master_key, &id)?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|_| QuarantineError::Crypto("invalid AES-256 key length".to_owned()))?;
        let mut nonce_base = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_base);
        let header = ObjectHeader {
            chunk_size: u32::try_from(CHUNK_SIZE)
                .map_err(|_| QuarantineError::Crypto("chunk size exceeds u32".to_owned()))?,
            total_size,
            nonce_base,
        };

        let temp_path = self.objects_dir().join(format!("{id}.tmp"));
        let object_path = self.object_path(&id);

        let plaintext_hash =
            match write_encrypted_object(&mut source, &cipher, &header, &id, &temp_path) {
                Ok(hash) => hash,
                Err(error) => {
                    remove_if_exists(&temp_path);
                    return Err(error);
                }
            };

        if plaintext_hash != candidate.sha256() {
            remove_if_exists(&temp_path);
            return Err(QuarantineError::NotEligible(format!(
                "{} changed since it was scanned (expected {}, found {})",
                original_path.display(),
                candidate.sha256(),
                plaintext_hash
            )));
        }

        match self.decrypt_object(&id, &temp_path, std::io::sink()) {
            Ok(verified) if verified == plaintext_hash => {}
            Ok(_) => {
                remove_if_exists(&temp_path);
                return Err(QuarantineError::Integrity(id));
            }
            Err(error) => {
                remove_if_exists(&temp_path);
                return Err(error);
            }
        }

        let item = QuarantineItem {
            id: id.clone(),
            original_path,
            sha256: plaintext_hash,
            size: total_size,
            quarantined_at: unix_now(),
            status: QuarantineStatus::Active,
            detection_summary: summarize_detections(candidate.detections()),
        };

        // Publish durably first, then index, then delete. A crash must never
        // leave a committed row whose object rename was lost: with the order
        // below, every failure rolls back what was already done instead of
        // leaving a row without an object.
        if let Err(error) = aegis_common::win32::rename_write_through(&temp_path, &object_path) {
            remove_if_exists(&temp_path);
            return Err(error.into());
        }
        // The object's bytes and directory entry must be durable before the
        // original is deleted: a power loss now would otherwise lose the only
        // copy. `write_encrypted_object` already fsynced the data; fsyncing
        // the published object again also covers the rename.
        if let Err(error) = sync_file(&object_path) {
            remove_if_exists(&object_path);
            return Err(error);
        }
        if let Err(error) = self.insert_item(&item, &detections_json, &original_text) {
            remove_if_exists(&object_path);
            return Err(error);
        }

        // Last check before the irreversible step: the bytes may have been
        // rewritten in place (or another hard link added) between the digest
        // check and here. Such a capture is rolled back completely — row and
        // object removed, original kept — instead of deleting a file whose
        // content no longer matches what was detected.
        if let Err(error) =
            verify_source_unchanged(&source, &pinned_fingerprint, pinned_links, pinned_modified)
        {
            let _ = self.delete_row(&id);
            remove_if_exists(&object_path);
            return Err(error);
        }

        if let Err(error) = aegis_common::win32::delete_file_by_handle(&source) {
            let _ = self.delete_row(&id);
            remove_if_exists(&object_path);
            return Err(QuarantineError::Io(std::io::Error::new(
                error.kind(),
                format!("cannot delete {}: {error}", item.original_path.display()),
            )));
        }
        // Closing the handle performs the deletion.
        drop(source);
        Ok(id)
    }

    /// List all items, newest first.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the index cannot be read.
    pub fn list(&self) -> Result<Vec<QuarantineItem>, QuarantineError> {
        let connection = state_connection!(&self.state_db);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM quarantine_items ORDER BY quarantined_at DESC, id DESC"
        );
        let mut statement = connection.prepare(&sql).map_err(map_sqlite)?;
        let mut rows = statement.query([]).map_err(map_sqlite)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(map_sqlite)? {
            let id: String = row.get(0).map_err(map_sqlite)?;
            let original_path: String = row.get(1).map_err(map_sqlite)?;
            let sha256: String = row.get(2).map_err(map_sqlite)?;
            let size: i64 = row.get(3).map_err(map_sqlite)?;
            let detection_summary: String = row.get(4).map_err(map_sqlite)?;
            let quarantined_at: i64 = row.get(5).map_err(map_sqlite)?;
            let status: String = row.get(6).map_err(map_sqlite)?;
            items.push(item_from_parts(
                id,
                original_path,
                sha256,
                size,
                detection_summary,
                quarantined_at,
                status,
            )?);
        }
        Ok(items)
    }

    /// Fetch one item by id.
    ///
    /// # Errors
    /// Returns [`QuarantineError::NotFound`] if the id is unknown, or a
    /// database error if the index cannot be read.
    pub fn get(&self, id: &str) -> Result<QuarantineItem, QuarantineError> {
        let connection = state_connection!(&self.state_db);
        let sql = format!("SELECT {SELECT_COLUMNS} FROM quarantine_items WHERE id = ?1");
        let mut statement = connection.prepare(&sql).map_err(map_sqlite)?;
        let mut rows = statement.query([id]).map_err(map_sqlite)?;
        let Some(row) = rows.next().map_err(map_sqlite)? else {
            return Err(QuarantineError::NotFound(id.to_owned()));
        };
        let id_value: String = row.get(0).map_err(map_sqlite)?;
        let original_path: String = row.get(1).map_err(map_sqlite)?;
        let sha256: String = row.get(2).map_err(map_sqlite)?;
        let size: i64 = row.get(3).map_err(map_sqlite)?;
        let detection_summary: String = row.get(4).map_err(map_sqlite)?;
        let quarantined_at: i64 = row.get(5).map_err(map_sqlite)?;
        let status: String = row.get(6).map_err(map_sqlite)?;
        item_from_parts(
            id_value,
            original_path,
            sha256,
            size,
            detection_summary,
            quarantined_at,
            status,
        )
    }

    /// Decrypt an item into `writer` and verify its integrity.
    ///
    /// Returns the SHA-256 of the decrypted content.
    ///
    /// # Errors
    /// Returns [`QuarantineError::NotFound`] for an unknown id,
    /// [`QuarantineError::Integrity`] on a GCM or hash mismatch, and
    /// [`QuarantineError::Io`] if the writer fails.
    pub fn decrypt_to<W: Write>(
        &self,
        id: &str,
        writer: W,
    ) -> Result<Sha256Digest, QuarantineError> {
        let item = self.get(id)?;
        let object = self.checked_object_path(&item.id)?;
        let digest = self.decrypt_object(&item.id, &object, writer)?;
        if digest != item.sha256 {
            return Err(QuarantineError::Integrity(item.id));
        }
        Ok(digest)
    }

    /// Mark an item as restored.
    ///
    /// # Errors
    /// Returns [`QuarantineError::NotFound`] for an unknown id, or a database
    /// error if the index cannot be updated.
    pub fn mark_restored(&mut self, id: &str) -> Result<(), QuarantineError> {
        let connection = state_connection!(&self.state_db);
        let changed = connection
            .execute(
                "UPDATE quarantine_items SET status = 'restored' WHERE id = ?1",
                [id],
            )
            .map_err(map_sqlite)?;
        if changed == 0 {
            return Err(QuarantineError::NotFound(id.to_owned()));
        }
        Ok(())
    }

    /// Delete an item and its object file.
    ///
    /// Deleting the encrypted object is the secure erase. The object is
    /// removed before the row so a failure never loses track of stored
    /// malware; if the row delete then fails the item is left pointing at a
    /// missing object and the error is reported.
    ///
    /// # Errors
    /// Returns [`QuarantineError::NotFound`] for an unknown id, or an I/O or
    /// database error if the delete fails.
    pub fn purge(&mut self, id: &str) -> Result<(), QuarantineError> {
        let item = self.get(id)?;
        let object = self.checked_object_path(&item.id)?;
        match fs::remove_file(&object) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let connection = state_connection!(&self.state_db);
        connection
            .execute(
                "DELETE FROM quarantine_items WHERE id = ?1",
                [item.id.as_str()],
            )
            .map_err(map_sqlite)?;
        Ok(())
    }

    /// Total size of stored objects in bytes.
    ///
    /// # Errors
    /// Returns [`QuarantineError`] if the objects directory cannot be read.
    pub fn total_size(&self) -> Result<u64, QuarantineError> {
        let directory = self.objects_dir();
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        let mut total = 0u64;
        for entry in entries {
            let entry = entry?;
            let is_object = entry
                .path()
                .extension()
                .is_some_and(|extension| extension.to_str() == Some("bin"));
            if is_object {
                total = total.saturating_add(entry.metadata()?.len());
            }
        }
        Ok(total)
    }

    fn objects_dir(&self) -> PathBuf {
        self.root.join(OBJECTS_DIRECTORY)
    }

    fn object_path(&self, id: &str) -> PathBuf {
        self.objects_dir().join(format!("{id}.bin"))
    }

    /// Object path for an id read from the metadata database.
    ///
    /// Ids are 32 lowercase hex characters; anything else (for example a
    /// tampered row containing `..\\..`) is refused before it reaches the
    /// file system.
    fn checked_object_path(&self, id: &str) -> Result<PathBuf, QuarantineError> {
        if !is_valid_id(id) {
            return Err(QuarantineError::InvalidPath(format!(
                "invalid quarantine item id {id:?}"
            )));
        }
        Ok(self.object_path(id))
    }

    fn insert_item(
        &self,
        item: &QuarantineItem,
        detections_json: &str,
        original_path: &str,
    ) -> Result<(), QuarantineError> {
        let size = i64::try_from(item.size).map_err(|_| {
            QuarantineError::Database(aegis_database::DatabaseError::Invalid(format!(
                "quarantine size {} does not fit in SQLite INTEGER",
                item.size
            )))
        })?;
        let connection = state_connection!(&self.state_db);
        connection
            .execute(
                "INSERT INTO quarantine_items \
                 (id, original_path, sha256, size, detections, detection_summary, quarantined_at, status) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                (
                    item.id.as_str(),
                    original_path,
                    item.sha256.to_hex(),
                    size,
                    detections_json,
                    item.detection_summary.as_str(),
                    item.quarantined_at,
                    status_to_str(item.status),
                ),
            )
            .map_err(map_sqlite)?;
        Ok(())
    }

    fn delete_row(&self, id: &str) -> Result<(), QuarantineError> {
        let connection = state_connection!(&self.state_db);
        connection
            .execute("DELETE FROM quarantine_items WHERE id = ?1", [id])
            .map_err(map_sqlite)?;
        Ok(())
    }

    /// Decrypt one object file, writing plaintext to `writer`.
    fn decrypt_object<W: Write>(
        &self,
        id: &str,
        object_path: &Path,
        mut writer: W,
    ) -> Result<Sha256Digest, QuarantineError> {
        let mut object = File::open(object_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                QuarantineError::Integrity(format!("{id}: stored object is missing"))
            } else {
                QuarantineError::Io(error)
            }
        })?;

        let mut header_bytes = vec![0u8; HEADER_LEN];
        object.read_exact(&mut header_bytes).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                QuarantineError::Integrity(id.to_owned())
            } else {
                QuarantineError::Io(error)
            }
        })?;
        let header = ObjectHeader::parse(&header_bytes)?;

        let key = item_key(&self.master_key, id)?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|_| QuarantineError::Crypto("invalid AES-256 key length".to_owned()))?;
        let buffer_len = usize::try_from(header.chunk_size)
            .map_err(|_| QuarantineError::Integrity(id.to_owned()))?
            .checked_add(TAG_LEN)
            .ok_or_else(|| QuarantineError::Integrity(id.to_owned()))?;
        let mut buffer = vec![0u8; buffer_len];
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        let mut index = 0u64;

        while offset < header.total_size {
            let remaining = header.total_size - offset;
            let plaintext_len = usize::try_from(remaining.min(u64::from(header.chunk_size)))
                .map_err(|_| QuarantineError::Integrity(id.to_owned()))?;
            let ciphertext_len = plaintext_len
                .checked_add(TAG_LEN)
                .ok_or_else(|| QuarantineError::Integrity(id.to_owned()))?;
            let ciphertext = buffer
                .get_mut(..ciphertext_len)
                .ok_or_else(|| QuarantineError::Integrity(id.to_owned()))?;
            object.read_exact(ciphertext).map_err(|error| {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    QuarantineError::Integrity(id.to_owned())
                } else {
                    QuarantineError::Io(error)
                }
            })?;

            let nonce = chunk_nonce(&header.nonce_base, index);
            let aad = chunk_aad(id, index, header.total_size);
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| QuarantineError::Integrity(id.to_owned()))?;
            hasher.update(&plaintext);
            writer.write_all(&plaintext)?;

            offset = offset.saturating_add(plaintext_len as u64);
            index = index.saturating_add(1);
        }

        // Trailing bytes mean the object was appended to or the header lied.
        let mut extra = [0u8; 1];
        if object.read(&mut extra)? != 0 {
            return Err(QuarantineError::Integrity(id.to_owned()));
        }

        let digest = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(digest.as_ref());
        Ok(Sha256Digest::from_bytes(bytes))
    }
}

/// Encrypt `source` into a new object file at `path` and fsync it.
///
/// Returns the SHA-256 of the plaintext that was encrypted.
fn write_encrypted_object(
    source: &mut File,
    cipher: &Aes256Gcm,
    header: &ObjectHeader,
    id: &str,
    path: &Path,
) -> Result<Sha256Digest, QuarantineError> {
    let mut object = OpenOptions::new().write(true).create_new(true).open(path)?;
    object.write_all(&header.encode())?;

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut offset = 0u64;
    let mut index = 0u64;

    while offset < header.total_size {
        let remaining = header.total_size - offset;
        let take = usize::try_from(remaining.min(u64::from(header.chunk_size)))
            .map_err(|_| QuarantineError::Crypto("chunk length exceeds usize".to_owned()))?;
        let slice = buffer
            .get_mut(..take)
            .ok_or_else(|| QuarantineError::Crypto("chunk exceeds buffer".to_owned()))?;
        source.read_exact(slice).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                QuarantineError::NotEligible(
                    "the file shrank while it was being quarantined".to_owned(),
                )
            } else {
                QuarantineError::Io(error)
            }
        })?;
        hasher.update(&*slice);

        let nonce = chunk_nonce(&header.nonce_base, index);
        let aad = chunk_aad(id, index, header.total_size);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &*slice,
                    aad: &aad,
                },
            )
            .map_err(|_| QuarantineError::Crypto("AES-GCM encryption failed".to_owned()))?;
        object.write_all(&ciphertext)?;

        offset = offset.saturating_add(take as u64);
        index = index.saturating_add(1);
    }

    // The file must not have grown while we read it.
    let mut extra = [0u8; 1];
    if source.read(&mut extra)? != 0 {
        return Err(QuarantineError::NotEligible(
            "the file grew while it was being quarantined".to_owned(),
        ));
    }

    object.sync_all()?;
    let digest = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(digest.as_ref());
    Ok(Sha256Digest::from_bytes(bytes))
}

/// Derive the per-item key: `HKDF-SHA256(master, salt = id, info = ...)`.
fn item_key(
    master: &[u8; MASTER_KEY_LEN],
    id: &str,
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, QuarantineError> {
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(id.as_bytes()), master);
    let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hkdf.expand(HKDF_INFO, &mut *key)
        .map_err(|error| QuarantineError::Crypto(format!("key derivation failed: {error}")))?;
    Ok(key)
}

/// Chunk nonce: the per-item base with the chunk index XORed into its last
/// eight bytes. XOR is injective in the index, so nonces are unique per item.
fn chunk_nonce(base: &[u8; NONCE_LEN], index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *base;
    for (slot, byte) in nonce.iter_mut().skip(4).zip(index.to_le_bytes()) {
        *slot ^= byte;
    }
    nonce
}

/// GCM additional data: item id || chunk index || total size.
fn chunk_aad(id: &str, index: u64, total_size: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(id.len() + 16);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(&index.to_le_bytes());
    aad.extend_from_slice(&total_size.to_le_bytes());
    aad
}

/// A random 128-bit item id as lowercase hex.
fn random_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

/// An item id is exactly 32 lowercase hexadecimal characters.
fn is_valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            if let Some(character) = HEX.get(usize::from(nibble)) {
                out.push(char::from(*character));
            }
        }
    }
    out
}

/// Orphans whose last write is older than this are deleted at open;
/// fresher ones are left alone because a live capture in another process
/// may still own them (see `reconcile_orphan_objects`).
///
/// The bound is deliberately a wall-clock heuristic: a capture stalled
/// longer than the grace period (a wedged reader, a system suspend past
/// 15 minutes) has its unreferenced `.tmp`/`.bin` reaped, but the reap
/// never touches the original file — the publish rename then fails, the
/// capture errors out honestly and the evidence is retained.
const ORPHAN_GRACE_PERIOD: Duration = Duration::from_secs(15 * 60);

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

fn status_to_str(status: QuarantineStatus) -> &'static str {
    match status {
        QuarantineStatus::Active => "active",
        QuarantineStatus::Restored => "restored",
        QuarantineStatus::Purged => "purged",
    }
}

fn status_from_str(value: &str) -> Result<QuarantineStatus, QuarantineError> {
    match value {
        "active" => Ok(QuarantineStatus::Active),
        "restored" => Ok(QuarantineStatus::Restored),
        "purged" => Ok(QuarantineStatus::Purged),
        other => Err(QuarantineError::Database(
            aegis_database::DatabaseError::Invalid(format!("unknown quarantine status {other:?}")),
        )),
    }
}

fn summarize_detections(detections: &[Detection]) -> String {
    detections
        .iter()
        .map(|detection| {
            format!(
                "{}: {} ({:?}, {}%)",
                source_name(detection.source),
                detection.name,
                detection.severity,
                detection.confidence.get()
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn source_name(source: DetectionSource) -> &'static str {
    match source {
        DetectionSource::Hash => "Hash",
        DetectionSource::Yara => "YARA",
        DetectionSource::Heuristic => "Heuristic",
    }
}

fn item_from_parts(
    id: String,
    original_path: String,
    sha256: String,
    size: i64,
    detection_summary: String,
    quarantined_at: i64,
    status: String,
) -> Result<QuarantineItem, QuarantineError> {
    let sha256 = sha256.parse::<Sha256Digest>().map_err(|error| {
        QuarantineError::Database(aegis_database::DatabaseError::Invalid(format!(
            "invalid quarantine digest: {error}"
        )))
    })?;
    let size = u64::try_from(size).map_err(|_| {
        QuarantineError::Database(aegis_database::DatabaseError::Invalid(
            "negative quarantine size".to_owned(),
        ))
    })?;
    Ok(QuarantineItem {
        id,
        original_path: PathBuf::from(original_path),
        sha256,
        size,
        quarantined_at,
        status: status_from_str(&status)?,
        detection_summary,
    })
}

/// Parse the detection metadata JSON stored beside a quarantine item.
///
/// This is a parser for untrusted stored data: it returns an error for
/// malformed input and never panics. It is exercised by the
/// `quarantine_metadata` fuzz target.
///
/// # Errors
/// Returns [`QuarantineError::Database`] with an `Invalid` detail when the
/// JSON is malformed or does not describe detections.
pub fn parse_detection_metadata(json: &str) -> Result<Vec<Detection>, QuarantineError> {
    serde_json::from_str(json).map_err(|error| {
        QuarantineError::Database(aegis_database::DatabaseError::Invalid(format!(
            "invalid quarantine detection metadata: {error}"
        )))
    })
}

fn map_sqlite<E: fmt::Display>(error: E) -> QuarantineError {
    QuarantineError::Database(aegis_database::DatabaseError::Invalid(format!(
        "quarantine metadata: {error}"
    )))
}

fn remove_if_exists(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            // Best effort: a leftover temporary object is inert ciphertext
            // and never the original file.
        }
    }
}

/// Re-check the open source handle against the identity captured when it was
/// opened, immediately before the delete-by-handle.
///
/// Everything is read through the handle, so a path swapped in the meantime
/// cannot answer. A mismatch (another object, another hard link, or bytes
/// rewritten after the digest check) aborts the capture: the caller rolls the
/// row and the object back and keeps the original.
fn verify_source_unchanged(
    source: &File,
    fingerprint: &aegis_common::win32::FileFingerprint,
    links: u32,
    modified: std::time::SystemTime,
) -> Result<(), QuarantineError> {
    let current = aegis_common::win32::file_fingerprint(source).map_err(QuarantineError::Io)?;
    if current != *fingerprint {
        return Err(QuarantineError::NotEligible(
            "the file was replaced while it was being quarantined; it was kept".to_owned(),
        ));
    }
    let current_links =
        aegis_common::win32::handle_hard_link_count(source).map_err(QuarantineError::Io)?;
    if current_links != links {
        return Err(QuarantineError::NotEligible(format!(
            "the hard link count of the file changed while it was being quarantined ({links} -> {current_links}); it was kept"
        )));
    }
    let current_modified = source.metadata()?.modified().map_err(QuarantineError::Io)?;
    if current_modified != modified {
        return Err(QuarantineError::NotEligible(
            "the file was rewritten after it was hashed, so it was kept".to_owned(),
        ));
    }
    Ok(())
}

/// Open `path` and fsync it.
///
/// Write access is requested because `FlushFileBuffers` (what `sync_all` uses
/// on Windows) rejects read-only handles.
fn sync_file(path: &Path) -> Result<(), QuarantineError> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use aegis_common::{Confidence, Config, Detection, FileReport, ScanStatus, Severity, Verdict};

    use super::*;

    /// Fail loudly if a test ever touches a path outside its temp root.
    fn assert_within(root: &Path, path: &Path) -> PathBuf {
        let root = root.canonicalize().expect("temp root exists");
        let absolute = std::path::absolute(path).expect("absolute path");
        let resolved = absolute.canonicalize().unwrap_or_else(|_| {
            let parent = absolute.parent().expect("path has a parent");
            let name = absolute.file_name().expect("path has a file name");
            parent.canonicalize().expect("parent exists").join(name)
        });
        assert!(
            resolved.starts_with(&root),
            "test path {resolved:?} escapes temp root {root:?}"
        );
        resolved
    }

    fn sha256(bytes: &[u8]) -> Sha256Digest {
        let digest = Sha256::digest(bytes);
        let mut output = [0u8; 32];
        output.copy_from_slice(digest.as_ref());
        Sha256Digest::from_bytes(output)
    }

    fn report(path: &Path, bytes: &[u8]) -> FileReport {
        FileReport {
            path: path.to_path_buf(),
            sha256: Some(sha256(bytes)),
            size: Some(bytes.len() as u64),
            status: ScanStatus::Complete,
            verdict: Verdict::Malicious,
            detections: vec![Detection {
                rule_id: "test-rule".to_owned(),
                name: "Test.Malware".to_owned(),
                severity: Severity::High,
                confidence: Confidence::new(95),
                source: DetectionSource::Hash,
                description: "unit-test detection".to_owned(),
            }],
            errors: Vec::new(),
        }
    }

    fn candidate(path: &Path, bytes: &[u8]) -> QuarantineCandidate {
        QuarantineCandidate::try_new(&report(path, bytes)).expect("eligible candidate")
    }

    struct Fixture {
        dir: tempfile::TempDir,
        store: QuarantineStore,
        protected: ProtectedPaths,
    }

    fn fixture(master_key: [u8; 32]) -> Fixture {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("quarantine");
        let state_db = dir.path().join("state.db");
        assert_within(dir.path(), &root);
        assert_within(dir.path(), &state_db);
        let store = QuarantineStore::open(&root, &state_db, master_key).expect("open store");
        let protected = ProtectedPaths::for_config(&Config::default());
        Fixture {
            dir,
            store,
            protected,
        }
    }

    fn object_path(fixture: &Fixture, id: &str) -> PathBuf {
        let path = fixture
            .dir
            .path()
            .join("quarantine")
            .join(OBJECTS_DIRECTORY)
            .join(format!("{id}.bin"));
        assert_within(fixture.dir.path(), &path)
    }

    fn write_sample(fixture: &Fixture, name: &str, bytes: &[u8]) -> PathBuf {
        let path = fixture.dir.path().join(name);
        assert_within(fixture.dir.path(), &path);
        fs::write(&path, bytes).expect("write sample");
        path
    }

    fn hex_decode(input: &str) -> Vec<u8> {
        let bytes = input.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).expect("hex");
                let low = (pair[1] as char).to_digit(16).expect("hex");
                u8::try_from((high << 4) | low).expect("byte")
            })
            .collect()
    }

    #[test]
    fn hkdf_matches_rfc5869_test_case_1() {
        // RFC 5869, Appendix A.1.
        let ikm = [0x0b; 22];
        let salt = hex_decode("000102030405060708090a0b0c");
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9");
        let hkdf = hkdf::Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut output = [0u8; 42];
        hkdf.expand(&info, &mut output).expect("valid length");
        assert_eq!(
            output.as_slice(),
            hex_decode(
                "3cb25f25faacd57a90434f64d0362f2a\
                 2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )
            .as_slice()
        );
    }

    #[test]
    fn chunk_nonces_are_unique_per_index() {
        let base = [0xaa; NONCE_LEN];
        let mut seen = HashSet::new();
        for index in 0..4096u64 {
            assert!(seen.insert(chunk_nonce(&base, index)));
        }
    }

    #[test]
    fn object_header_round_trips_and_rejects_garbage() {
        let header = ObjectHeader {
            chunk_size: 4096,
            total_size: 123_456,
            nonce_base: [7; NONCE_LEN],
        };
        let encoded = header.encode();
        assert_eq!(ObjectHeader::parse(&encoded).expect("valid header"), header);

        assert!(ObjectHeader::parse(&[]).is_err());
        assert!(ObjectHeader::parse(&[0u8; HEADER_LEN]).is_err());
        let mut bad_version = encoded.clone();
        bad_version[8] = 0xff;
        assert!(ObjectHeader::parse(&bad_version).is_err());
        let mut zero_chunk = encoded.clone();
        zero_chunk[10] = 0;
        zero_chunk[11] = 0;
        zero_chunk[12] = 0;
        zero_chunk[13] = 0;
        assert!(ObjectHeader::parse(&zero_chunk).is_err());
        assert!(ObjectHeader::parse(&encoded[..HEADER_LEN - 1]).is_err());
    }

    #[test]
    fn round_trip_quarantine_list_get_decrypt() {
        let mut fixture = fixture([0x11; 32]);
        // More than two chunks exercises multi-chunk framing.
        let content: Vec<u8> = (0..(CHUNK_SIZE * 2 + 123))
            .map(|index| u8::try_from(index % 251).expect("byte"))
            .collect();
        let file = write_sample(&fixture, "sample.bin", &content);
        let candidate = candidate(&file, &content);

        let id = fixture
            .store
            .quarantine(&candidate, &fixture.protected)
            .expect("quarantine");
        assert!(!file.exists(), "the original must be gone");
        assert!(object_path(&fixture, &id).exists());

        let items = fixture.store.list().expect("list");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, id);
        assert_eq!(items[0].original_path, file);
        assert_eq!(items[0].sha256, sha256(&content));
        assert_eq!(items[0].size, content.len() as u64);
        assert_eq!(items[0].status, QuarantineStatus::Active);
        assert!(items[0].detection_summary.contains("Test.Malware"));

        let item = fixture.store.get(&id).expect("get");
        assert_eq!(item, items[0]);

        let mut decrypted = Vec::new();
        let digest = fixture
            .store
            .decrypt_to(&id, &mut decrypted)
            .expect("decrypt");
        assert_eq!(digest, sha256(&content));
        assert_eq!(decrypted, content);

        assert!(fixture.store.total_size().expect("total size") > 0);
    }

    #[test]
    fn quarantined_object_is_readable_after_the_publish_sequence() {
        let mut fixture = fixture([0x9b; 32]);
        let content = b"durable object".to_vec();
        let file = write_sample(&fixture, "durable.bin", &content);
        let id = fixture
            .store
            .quarantine(&candidate(&file, &content), &fixture.protected)
            .expect("quarantine");

        // The object was fsynced after the rename and before the original was
        // deleted; it must still be openable and decryptable afterwards.
        let object = object_path(&fixture, &id);
        let mut header = [0u8; HEADER_LEN];
        File::open(&object)
            .expect("published object is readable")
            .read_exact(&mut header)
            .expect("object header");
        assert_eq!(&header[..OBJECT_MAGIC.len()], &OBJECT_MAGIC);

        let mut decrypted = Vec::new();
        fixture
            .store
            .decrypt_to(&id, &mut decrypted)
            .expect("decrypt");
        assert_eq!(decrypted, content);
    }

    #[test]
    fn stored_object_is_ciphertext_not_plaintext() {
        let mut fixture = fixture([0x9a; 32]);
        const MARKER: &[u8] = b"AEGIS-PLAINTEXT-MARKER-0123456789";
        let mut content = MARKER.to_vec();
        content.extend_from_slice(&[0x42; 4096]);

        let file = write_sample(&fixture, "secret.bin", &content);
        let id = fixture
            .store
            .quarantine(&candidate(&file, &content), &fixture.protected)
            .expect("quarantine");

        let stored = fs::read(object_path(&fixture, &id)).expect("read object");
        assert_ne!(stored, content, "the stored object must not be plaintext");
        assert!(
            !stored.windows(MARKER.len()).any(|window| window == MARKER),
            "the stored object must not contain the plaintext marker"
        );

        let mut decrypted = Vec::new();
        fixture
            .store
            .decrypt_to(&id, &mut decrypted)
            .expect("decrypt");
        assert_eq!(decrypted, content);
    }

    #[test]
    fn tampered_object_fails_integrity() {
        let mut fixture = fixture([0x22; 32]);
        let content = b"tamper me".to_vec();
        let file = write_sample(&fixture, "tamper.bin", &content);
        let id = fixture
            .store
            .quarantine(&candidate(&file, &content), &fixture.protected)
            .expect("quarantine");

        let object = object_path(&fixture, &id);
        let mut bytes = fs::read(&object).expect("read object");
        let last = bytes.last_mut().expect("non-empty object");
        *last ^= 0xff;
        fs::write(&object, &bytes).expect("write tampered object");

        let mut output = Vec::new();
        let error = fixture
            .store
            .decrypt_to(&id, &mut output)
            .expect_err("tampering must fail");
        assert!(matches!(error, QuarantineError::Integrity(_)));
    }

    #[test]
    fn changed_content_is_not_quarantined() {
        let mut fixture = fixture([0x33; 32]);
        let file = write_sample(&fixture, "changed.bin", b"bytes on disk");
        // The candidate was built from a report about different bytes.
        let candidate = candidate(&file, b"bytes at detection time");

        let error = fixture
            .store
            .quarantine(&candidate, &fixture.protected)
            .expect_err("hash mismatch must abort");
        assert!(matches!(error, QuarantineError::NotEligible(_)));
        assert!(file.exists(), "the original must be kept");
        assert!(
            fs::read_dir(
                fixture
                    .dir
                    .path()
                    .join("quarantine")
                    .join(OBJECTS_DIRECTORY)
            )
            .expect("objects dir")
            .next()
            .is_none(),
            "no temporary object may be left behind"
        );
    }

    #[test]
    fn protected_path_is_rejected() {
        let mut fixture = fixture([0x44; 32]);
        let protected_dir = fixture.dir.path().join("protected");
        assert_within(fixture.dir.path(), &protected_dir);
        fs::create_dir_all(&protected_dir).expect("protected dir");
        let file = protected_dir.join("keep.bin");
        assert_within(fixture.dir.path(), &file);
        fs::write(&file, b"do not touch").expect("write protected file");

        let config = Config {
            protected_paths_extra: vec![protected_dir],
            ..Config::default()
        };
        let protected = ProtectedPaths::for_config(&config);
        let candidate = candidate(&file, b"do not touch");

        let error = fixture
            .store
            .quarantine(&candidate, &protected)
            .expect_err("protected paths are refused");
        assert!(matches!(error, QuarantineError::ProtectedPath(path) if path == file));
        assert_eq!(fs::read(&file).expect("file intact"), b"do not touch");
    }

    #[cfg(windows)]
    #[test]
    fn locked_file_fails_without_killing_processes() {
        let mut fixture = fixture([0x55; 32]);
        let content = b"locked content";
        let file = write_sample(&fixture, "locked.bin", content);
        // A handle that does not share delete access makes the quarantine
        // open (which requests DELETE) fail with a sharing violation.
        let held = aegis_common::win32::open_for_quarantine(&file).expect("hold the file");
        let candidate = candidate(&file, content);

        let error = fixture
            .store
            .quarantine(&candidate, &fixture.protected)
            .expect_err("a locked file must be refused");
        assert!(matches!(&error, QuarantineError::Io(_)));
        assert!(error.to_string().contains("locked or running"));

        drop(held);
        assert!(file.exists(), "the locked file must be untouched");
    }

    /// While the capture holds the file, no other handle may open it for
    /// writing: a writer admitted by the old `FILE_SHARE_WRITE` mode could
    /// rewrite the bytes between the digest check and the delete-by-handle.
    #[cfg(windows)]
    #[test]
    fn quarantine_handle_refuses_concurrent_writers() {
        let temp = tempfile::tempdir().expect("temp dir");
        let file = temp.path().join("sample.bin");
        fs::write(&file, b"captured bytes").expect("sample");

        let held = aegis_common::win32::open_for_quarantine(&file).expect("capture handle");
        let error = OpenOptions::new()
            .write(true)
            .open(&file)
            .expect_err("no writer may open the file while the capture holds it");
        assert_eq!(
            error.raw_os_error(),
            Some(32),
            "expected ERROR_SHARING_VIOLATION (32), got {error:?}"
        );

        drop(held);
        OpenOptions::new()
            .write(true)
            .open(&file)
            .expect("writing works again once the capture is done");
    }

    /// The last-minute re-check must catch bytes rewritten in place after the
    /// digest check. An ordinary writer cannot coexist with the capture's
    /// share mode (`quarantine_handle_refuses_concurrent_writers` covers
    /// that), so this guard exists for the write vectors that bypass handle
    /// share modes — a memory-mapped view opened earlier. Those are
    /// simulated here with a writer that holds a permissive handle next to
    /// the inspected one, since the capture's own share mode would refuse a
    /// writer outright.
    #[cfg(windows)]
    #[test]
    fn a_file_rewritten_after_hashing_is_refused_before_the_delete() {
        let temp = tempfile::tempdir().expect("temp dir");
        let file = temp.path().join("sample.bin");
        fs::write(&file, b"original bytes").expect("sample");

        let mut writer = OpenOptions::new().write(true).open(&file).expect("writer");
        let source = std::fs::File::open(&file).expect("inspected handle");
        let fingerprint = aegis_common::win32::file_fingerprint(&source).expect("fingerprint");
        let links = aegis_common::win32::handle_hard_link_count(&source).expect("links");
        let modified = source
            .metadata()
            .expect("metadata")
            .modified()
            .expect("modified time");

        verify_source_unchanged(&source, &fingerprint, links, modified)
            .expect("nothing has changed yet");

        // Make sure the rewrite lands in a different timestamp tick.
        std::thread::sleep(std::time::Duration::from_millis(50));
        writer
            .write_all(b" and then it was rewritten")
            .expect("in-place rewrite");
        writer.sync_all().expect("flush");
        drop(writer);

        // The pinned fingerprint carries the last-write and change times, so
        // an in-place write is caught by the identity comparison first.
        let error = verify_source_unchanged(&source, &fingerprint, links, modified)
            .expect_err("an in-place rewrite must be detected");
        assert!(
            matches!(error, QuarantineError::NotEligible(_)),
            "unexpected error: {error}"
        );
        assert!(
            error.to_string().contains("while it was being quarantined"),
            "{error}"
        );
        assert!(file.exists(), "the original is kept, never deleted");

        // The dedicated last-write-time comparison must also refuse a change
        // the identity comparison cannot see: re-pin the identity as it is
        // now and keep the write time from before the rewrite.
        let current = aegis_common::win32::file_fingerprint(&source).expect("fingerprint now");
        let error = verify_source_unchanged(&source, &current, links, modified)
            .expect_err("a changed write time must be detected");
        assert!(error.to_string().contains("rewritten"), "{error}");
        assert!(file.exists(), "the original is kept, never deleted");
    }

    /// A second name for the same object would survive the delete-by-handle,
    /// so a hard-linked file is refused instead of quarantined.
    #[test]
    fn a_hard_linked_file_is_not_quarantined() {
        let mut fixture = fixture([0x88; 32]);
        let content = b"two names for one object";
        let file = write_sample(&fixture, "linked.bin", content);
        let other = fixture.dir.path().join("other-name.bin");
        assert_within(fixture.dir.path(), &other);
        fs::hard_link(&file, &other).expect("second hard link");

        let error = fixture
            .store
            .quarantine(&candidate(&file, content), &fixture.protected)
            .expect_err("a file with two names must be refused");
        assert!(error.to_string().contains("hard links"), "{error}");
        assert!(
            file.exists() && other.exists(),
            "both names must be kept untouched"
        );
        assert!(
            fs::read_dir(
                fixture
                    .dir
                    .path()
                    .join("quarantine")
                    .join(OBJECTS_DIRECTORY)
            )
            .expect("objects dir")
            .next()
            .is_none(),
            "no object may be written for a refused capture"
        );
    }

    /// Simulate a file whose last write is `when` — the state a crashed
    /// capture's leftovers are in by the time anything opens the store
    /// again.
    fn backdate(path: &Path, when: SystemTime) {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open for backdating");
        file.set_times(std::fs::FileTimes::new().set_modified(when))
            .expect("set the write time");
    }

    /// A crash between the durable publish and the index write leaves an
    /// object no row references: it can never be listed, restored or purged,
    /// so it is removed at open instead of accumulating forever.
    #[test]
    fn open_removes_orphan_objects_from_a_crashed_capture() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().join("quarantine");
        let state_db = temp.path().join("state.db");
        let key = [0xbb; 32];
        QuarantineStore::open(&root, &state_db, key).expect("open");
        let objects = root.join(OBJECTS_DIRECTORY);

        let orphan_tmp = objects.join("0123456789abcdef.tmp");
        fs::write(&orphan_tmp, b"inert ciphertext").expect("orphan temp");
        let orphan_bin = objects.join(format!("{}.bin", "a".repeat(32)));
        fs::write(&orphan_bin, b"object without a row").expect("orphan object");
        // Anything that is not one of ours is left alone.
        let unrelated = objects.join("notes.txt");
        fs::write(&unrelated, b"not ours").expect("unrelated file");

        // Crash leftovers are, by definition, not being written anymore:
        // age them past the grace period that protects live captures.
        let crashed_long_ago = SystemTime::now() - ORPHAN_GRACE_PERIOD - Duration::from_secs(60);
        backdate(&orphan_tmp, crashed_long_ago);
        backdate(&orphan_bin, crashed_long_ago);

        QuarantineStore::open(&root, &state_db, key).expect("reopen");

        assert!(
            !orphan_tmp.exists(),
            "an interrupted capture's temporary object must be removed"
        );
        assert!(
            !orphan_bin.exists(),
            "an object without a row must be removed"
        );
        assert!(unrelated.exists(), "files that are not ours are kept");
    }

    /// The publish window is real: `capture` renames the object into place
    /// durably *before* it inserts the index row, so an `open` running in
    /// that window sees an `<id>.bin` with no row — and an open during
    /// another capture sees its live `<id>.tmp`. Neither is a crashed
    /// capture's leftover, and deleting them would destroy the only copy of
    /// the evidence once the capture removes the original. Freshness, not
    /// the missing row alone, decides; once the grace period passes with no
    /// write, the files are removed like any other orphan.
    #[test]
    fn open_keeps_fresh_objects_of_a_concurrent_capture() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().join("quarantine");
        let state_db = temp.path().join("state.db");
        let key = [0xcc; 32];
        QuarantineStore::open(&root, &state_db, key).expect("open");
        let objects = root.join(OBJECTS_DIRECTORY);

        // Published (renamed into place) but not yet indexed.
        let publishing = objects.join(format!("{}.bin", "d".repeat(32)));
        fs::write(&publishing, b"renamed, row not inserted yet").expect("publishing object");
        // Still being written by a capture in flight.
        let capturing = objects.join("fedcba9876543210.tmp");
        fs::write(&capturing, b"an active capture owns this").expect("live temp");

        QuarantineStore::open(&root, &state_db, key).expect("open during the window");

        assert!(
            publishing.exists(),
            "an object inside the publish window must survive a concurrent open"
        );
        assert!(
            capturing.exists(),
            "an in-flight capture's temp must survive a concurrent open"
        );

        // With no write for longer than a capture could plausibly need they
        // are crash leftovers like any other, and the next open clears them.
        let stale = SystemTime::now() - ORPHAN_GRACE_PERIOD - Duration::from_secs(60);
        backdate(&publishing, stale);
        backdate(&capturing, stale);

        QuarantineStore::open(&root, &state_db, key).expect("open after the grace period");

        assert!(
            !publishing.exists(),
            "a stale object without a row must be removed"
        );
        assert!(
            !capturing.exists(),
            "a stale temp without a capture must be removed"
        );
    }

    /// The inverse case is deliberate: a row whose object is missing stays
    /// listed. Deleting the metadata would erase the record of a real
    /// detection; the item fails honestly the moment it is used.
    #[test]
    fn a_row_without_its_object_stays_visible_after_open() {
        let mut fixture = fixture([0xaa; 32]);
        let content = b"the object disappears behind our back".to_vec();
        let file = write_sample(&fixture, "gone.bin", &content);
        let id = fixture
            .store
            .quarantine(&candidate(&file, &content), &fixture.protected)
            .expect("quarantine");
        fs::remove_file(object_path(&fixture, &id)).expect("remove the object");

        let reopened = QuarantineStore::open(
            &fixture.dir.path().join("quarantine"),
            &fixture.dir.path().join("state.db"),
            [0xaa; 32],
        )
        .expect("reopen");

        let items = reopened.list().expect("list");
        assert!(
            items.iter().any(|item| item.id == id),
            "the record of the detection must stay listed"
        );
        let mut sink = Vec::new();
        let error = reopened
            .decrypt_to(&id, &mut sink)
            .expect_err("the item must fail honestly, not silently vanish");
        assert!(
            matches!(error, QuarantineError::Integrity(_)),
            "expected an integrity failure, got {error:?}"
        );
    }

    #[test]
    fn purge_removes_object_and_row() {
        let mut fixture = fixture([0x66; 32]);
        let content = b"purge me".to_vec();
        let file = write_sample(&fixture, "purge.bin", &content);
        let id = fixture
            .store
            .quarantine(&candidate(&file, &content), &fixture.protected)
            .expect("quarantine");
        let object = object_path(&fixture, &id);
        assert!(object.exists());

        fixture.store.purge(&id).expect("purge");
        assert!(!object.exists(), "the object must be deleted");
        assert!(matches!(
            fixture.store.get(&id),
            Err(QuarantineError::NotFound(_))
        ));
        assert!(fixture.store.list().expect("list").is_empty());
        assert_eq!(fixture.store.total_size().expect("total size"), 0);
        assert!(matches!(
            fixture.store.decrypt_to(&id, std::io::sink()),
            Err(QuarantineError::NotFound(_))
        ));
    }

    #[test]
    fn tampered_metadata_id_is_refused_before_the_filesystem() {
        let fixture = fixture([0x88; 32]);
        let connection =
            aegis_database::cache::open_state(&fixture.store.state_db).expect("state database");
        connection
            .execute(
                "INSERT INTO quarantine_items \
                 (id, original_path, sha256, size, detections, detection_summary, quarantined_at, status) \
                 VALUES (?1, 'C:\\escape', ?2, 0, '[]', '', 0, 'active')",
                (
                    "..\\..\\escape",
                    Sha256Digest::from_bytes([0u8; 32]).to_hex(),
                ),
            )
            .expect("insert tampered row");

        let error = fixture
            .store
            .decrypt_to("..\\..\\escape", std::io::sink())
            .expect_err("path traversal must be refused");
        assert!(matches!(error, QuarantineError::InvalidPath(_)));
    }

    #[test]
    fn total_size_tracks_objects() {
        let mut fixture = fixture([0x77; 32]);
        assert_eq!(fixture.store.total_size().expect("empty"), 0);

        let first = write_sample(&fixture, "first.bin", &[1u8; 5000]);
        let first_id = fixture
            .store
            .quarantine(&candidate(&first, &[1u8; 5000]), &fixture.protected)
            .expect("first");
        let second = write_sample(&fixture, "second.bin", &[2u8; 9000]);
        let second_id = fixture
            .store
            .quarantine(&candidate(&second, &[2u8; 9000]), &fixture.protected)
            .expect("second");

        let first_len = fs::metadata(object_path(&fixture, &first_id))
            .expect("first object")
            .len();
        let second_len = fs::metadata(object_path(&fixture, &second_id))
            .expect("second object")
            .len();
        assert_eq!(
            fixture.store.total_size().expect("both"),
            first_len + second_len
        );

        fixture.store.purge(&first_id).expect("purge first");
        assert_eq!(fixture.store.total_size().expect("one"), second_len);

        let restored = fixture.store.mark_restored(&second_id);
        assert!(restored.is_ok());
        assert_eq!(
            fixture.store.get(&second_id).expect("get").status,
            QuarantineStatus::Restored
        );
    }

    #[test]
    fn malformed_key_file_is_rejected_without_dpapi() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key_path = dir.path().join("quarantine.key");
        assert_within(dir.path(), &key_path);
        fs::write(&key_path, b"not a key file").expect("write key");

        let error =
            QuarantineStore::load_or_create_master_key(&key_path).expect_err("malformed key");
        assert!(matches!(error, QuarantineError::Crypto(_)));
    }

    #[test]
    fn detection_metadata_parser_rejects_garbage() {
        assert!(parse_detection_metadata("not json").is_err());
        assert!(parse_detection_metadata("{}").is_err());
        assert!(parse_detection_metadata("[]")
            .expect("empty list")
            .is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn quarantine_refuses_a_protected_root_in_short_form() {
        let mut fixture = fixture([0x44; 32]);
        let workspace = tempfile::tempdir().expect("temp dir");
        let long_root = workspace.path().join("Aegis Protected Root With Long Name");
        fs::create_dir_all(&long_root).expect("create long dir");

        let short = aegis_common::win32::short_path(&long_root).expect("short path");
        if short
            .to_string_lossy()
            .eq_ignore_ascii_case(&long_root.to_string_lossy())
        {
            panic!(
                "8.3 short names are disabled on this volume; the short-name bypass cannot be verified"
            );
        }

        let config = Config {
            protected_paths_extra: vec![long_root],
            ..Config::default()
        };
        let protected = ProtectedPaths::for_config(&config);
        let candidate =
            QuarantineCandidate::try_new(&report(&short.join("sample.exe"), b"short-name sample"))
                .expect("eligible candidate");

        let error = fixture
            .store
            .quarantine(&candidate, &protected)
            .expect_err("a protected path in short form must be refused");
        assert!(
            matches!(error, QuarantineError::ProtectedPath(_)),
            "unexpected error: {error:?}"
        );
    }
}
