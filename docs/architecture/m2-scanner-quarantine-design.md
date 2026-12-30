# M2 Scanner and Quarantine - design

Status: approved design (2026-12-23) with owner changes. Scope: PLAN.md M2 -
quick/full/custom scan, exclusions, quarantine, restore, audit logs.

## Decisions

| Topic | Decision |
|---|---|
| License | MIT; no ClamAV code or databases (ADR-011) |
| MSRV | 1.95 (ADR-012) |
| Unsafe code | Only in `aegis-common::win32`, behind safe wrappers (ADR-016) |
| Quarantine crypto | AES-256-GCM, per-item keys via HKDF-SHA256 from a machine-scope DPAPI master key (ADR-017) |
| Audit | Append-only HMAC-SHA256 chain, fail-closed (ADR-018) |
| Exclusions | `globset` patterns on normalized absolute paths, no negation (ADR-019) |
| Scan cache | Path + volume serial + file id + size + mtime + change time, 7-day TTL for Clean (ADR-020) |
| Quarantine trigger | Opt-in, only `Malicious` from Hash/YARA High+70 |

Quarantine encryption is **defanging, not secrecy**: administrators and SYSTEM can
decrypt. It prevents in-place execution and casual theft of stored malware.

## 1. Scan modes

| Mode | Roots |
|---|---|
| Custom | `aegis scan <path>` or repeated `--path` |
| Quick | `quick_scan_targets` (defaults: Startup folders, `System32\Tasks`, Run/RunOnce and service executables, temp dirs, Downloads, Desktop, `%PROGRAMDATA%`) |
| Full | All fixed drives (`full_scan_roots` overrides), incremental and resumable |

`%VAR%` references are expanded; missing paths are skipped with a warning. Aegis's
own data directory is always excluded internally.

## 2. Incremental scanning and the hash cache

- Key: normalized path, volume serial, 128-bit file id, size, last-write time and
  change time (all from an open handle).
- Only `Complete` results are stored. Partial/Skipped/Unknown are never cached.
- Invalidation: identity change -> rescan; signature DB version change -> re-run
  hash lookup from the cached digest without rereading; rule/engine change ->
  rescan; clean entries expire after `cache_ttl_days` (default 7).
- Bounded (LRU eviction by `last_scanned`) and validated on read.
- Full scans checkpoint into `scan_session` and support `--resume`.

## 3. Exclusions

- `exclusions: ["C:\\ProgramData\\Vendor\\*", "**\\node_modules\\**"]`, matched
  case-insensitively on Windows against both the requested and canonicalized
  absolute path (junction/`..` bypass prevention). Bare file names never match.
- Validation rejects empty/invalid patterns and bare-all patterns such as `**`.
  Broad patterns are allowed with a warning (the config is admin-owned).
- Exclusions are logged per scan with per-pattern hit counts and appear in the
  report as `Excluded`, never as `Clean`. `--no-exclusions` overrides them.
- They can never suppress quarantine/restore and are never accepted from
  unprivileged IPC (M3).

## 4. Quarantine

### Eligibility (type-enforced)

`QuarantineCandidate::try_new(&FileReport)` is the only constructor, and its
fields are private to `candidate.rs`. It requires `ScanStatus::Complete`,
`Verdict::Malicious`, a SHA-256 digest, **and** a `Hash` or `Yara` detection
with severity >= High and confidence >= 70 (YARA only counts with that
metadata). `Partial`/`Skipped` scans, heuristic-only, `Suspicious`, `Unknown`
and `Clean` reports cannot construct a candidate. Quarantine is opt-in
(`--quarantine` or `quarantine_on_detect`), never automatic in M2.

### Protected paths

Never quarantined, never a restore destination: `%SystemRoot%` (whole tree),
`EFI`, `Boot`, `Recovery`, `System Volume Information`, Defender's data, boot
files and kernel memory files at the system-drive root, device namespaces,
Aegis's data and install directories, and `protected_paths_extra`. Checks are
lexical, case-insensitive and component-aware (`ProtectedPaths`).

### Storage

- `%PROGRAMDATA%\Aegis\quarantine\objects\<128-bit random id>.bin`, opaque names.
- Chunked AES-256-GCM within the memory budget; per-item key =
  HKDF-SHA256(master key, salt = item id, info = "aegis-quarantine-v1"); nonce =
  chunk index with a random per-item base. AAD binds item id, chunk index and
  total size.
- Master key: 32 random bytes, stored DPAPI-protected (machine scope) in
  `%PROGRAMDATA%\Aegis\keys\quarantine.key`.
- Integrity: plaintext SHA-256 in the metadata DB plus the GCM tags; verified
  before any restore.
- Metadata in SQLite (`data_dir\state\aegis-state.db`): id, original path,
  sha256, size, detections, timestamps, status.
- Directory ACL: strict DACL (SYSTEM/Administrators full, no user write),
  verified by `win32::verify_private_directory`; the CLI requires elevation and
  prints a clear error otherwise.

### Quarantine sequence (TOCTOU-safe)

1. Audit intent (durably).
2. Open the file **by handle without following reparse points**, with read and
   delete access; a locked or running file fails (never kill processes).
3. Re-hash the exact handle bytes; abort on mismatch with the detection digest.
4. Encrypt chunk by chunk, write the object, fsync.
5. Decrypt-verify the stored object.
6. Delete the original **by handle** (no path race).
7. Audit commit.

Any failure before step 7 leaves the original in place and the audit shows an
abort.

## 5. Restore and purge

- Explicit and confirmed: `aegis quarantine restore <id>` prompts; `--yes` for
  scripts. M3 will add authenticated admin IPC.
- Never overwrites: `CREATE_NEW` semantics, temp file + rename without replace.
- Original directory gone: refuse and require `--to <existing directory>`.
- Destination exists: refuse; `--to` is the explicit alternative.
- Destination is validated like quarantine: canonical existing directory, not a
  reparse trick, not a protected path.
- Purge: explicit and confirmed; deleting the encrypted object is the secure
  erase. Retention is indefinite until purge; a size threshold warns.

## 6. Audit log

- `data_dir\audit\audit-*.jsonl`, append-only, blocking writes,
  `FlushFileBuffers` per record. Never the lossy non-blocking diagnostic writer.
- Record: `seq`, UTC timestamp, event, actor, details, `prev_mac`, `mac` =
  HMAC-SHA256(key, canonical record || prev_mac). DPAPI-protected key; chain
  continues across rotation.
- Fail closed: quarantine, restore, purge and config changes are refused when
  the audit record cannot be durably written, with a loud error.
- `aegis audit verify` recomputes the chain. Truncation resistance is limited
  until M5 signed checkpoints (residual risk).

## 7. Registry-derived targets

Run/RunOnce and service `ImagePath` values are untrusted strings: strict parsing
of quotes, arguments, `\??\` prefixes and `%VAR%` expansion; results pass the
same protected-path and exclusion checks. Registry access is read-only.
`parse_registry_command` is pure and fuzzed.

## 8. Dependencies

`globset`, `aes-gcm`, `hkdf`, `hmac`, `rand`, `zeroize`, `windows-sys` (all
MIT/Apache-2.0), plus the M1 set. MSRV 1.95 is checked with `cargo metadata` and
the CI MSRV job.

## 9. Test safety

Quarantine/restore/purge/cache/audit tests may only touch paths created by the
test inside a temp directory; a guard panics on any path outside its temp root.
Tests never touch `%PROGRAMDATA%\Aegis`, the real registry (only sample strings),
Defender or any system path. DPAPI/ACL behavior is injectable: stores take a raw
key and the CLI performs ACL checks. EICAR is generated at runtime.

## 10. Work split (Phase 0 interfaces fixed first)

| Phase | Owner | Files |
|---|---|---|
| 0 | lead | Config fields, shared types, `win32`, `QuarantineCandidate`/`ProtectedPaths`, stubs, deps, ADRs/design |
| A | agent | `aegis-common::exclusions` + `exclusion_pattern` fuzz target |
| B | agent | `aegis-scanner::targets` + `registry_path` fuzz target |
| C | agent | `aegis-database::cache` + `aegis-scanner::cache` |
| D | agent | `aegis-quarantine::store` + `quarantine_metadata` fuzz target |
| E | agent | `aegis-quarantine::restore` + `restore_path` fuzz target |
| F | agent | `aegis-common::audit` + `audit_record` fuzz target |
| G | agent | `aegis-cli` commands + end-to-end tests |
| H | agent | Docs, threat model, fuzz docs |

## 11. Test plan

- Unit: exclusions, cache invalidation matrix, target parsing, quarantine
  encrypt/decrypt/integrity, protected paths, restore traversal/overwrite/gone
  path, audit chain verify and tamper detection.
- Integration (CLI, EICAR at runtime): scan -> quarantine -> list -> restore ->
  byte compare; restore refuses overwrite; exclusions logged; modified file
  rescanned; cache hit on unchanged file; audit verify fails after tampering.
- Property: heuristic-only/Suspicious never construct a candidate; restore never
  writes outside the chosen directory; cached Clean only for Complete.
- Fuzz: `exclusion_pattern`, `registry_path`, `quarantine_metadata`,
  `audit_record`, `restore_path` (plus existing targets; `config_parse` covers
  the new fields).
- Windows ACL/symlink tests are `#[ignore]`d with a reason and run in CI.

## 12. Threat-model additions

- `quarantine.md`: Q-14 protected system path, Q-15 restore overwrite/traversal,
  Q-16 quarantine of non-malicious or heuristic-only results, Q-17 key
  compromise/decryption, Q-18 purge/data loss.
- `foundation.md`: CFG-13 exclusion abuse, CFG-14 audit loss/tamper, CFG-15
  scan-cache poisoning, CFG-16 quarantine ACL/owner verification.
- `parsers.md`: PAR-15 quarantine metadata parser, PAR-16 audit record parser.

## 13. Decisions during implementation

- **`--resume` is cache-based.** Completed files are reused from the persistent
  scan cache (the expensive part); the directory walk restarts. A separate
  last-path checkpoint adds complexity without changing what is re-analyzed, so
  the `scan_session` table is reserved for later use.
- **Crypto crates, not local implementations.** `hmac`/`hkdf` 0.13 work with
  `sha2` 0.11; the audit log uses `hmac::Hmac<Sha256>` and the quarantine key
  derivation uses `hkdf::Hkdf<Sha256>` (RFC 5869 vector kept as a test).
- **Audit intent before action.** `QuarantineIntent`, `RestoreIntent` and
  `PurgeIntent` are appended durably before the operation; the outcome event
  follows. A failed intent write refuses the action. A failed outcome write is
  reported loudly and exits non-zero, but cannot undo the completed action.
- **ACL verification needs a test seam.** The CLI verifies the quarantine
  directory owner/DACL in production. Tests run in user-owned temp directories,
  so a debug-build-only environment variable
  (`AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR=1`) bypasses the check with a loud
  warning; release builds ignore it.
- **Quarantine index stays in `aegis-state.db` alongside the scan cache.** The
  table is created idempotently by the quarantine store on top of schema v1;
  future schema changes go through a new `user_version` migration.
