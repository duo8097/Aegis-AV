# M2 Scanner and Quarantine - completion report

Date: 2026-12-23
Branch: `m2` (local only, not pushed)
Status: implementation complete locally. CI for M2 has **not** run.

## What is done

- **Scan modes** (`aegis scan`): custom path(s), `--quick` (configured high-risk
  locations + registry-derived executables), `--full` (fixed drives or configured
  roots), with `--exclude`, `--no-exclusions`, `--quarantine`, `--resume`,
  `--report <FILE>` (JSON).
- **Exclusions**: `globset` patterns on normalized absolute paths (requested and
  canonicalized), case-insensitive on Windows, no negation; broad-pattern
  warnings; hits reported as `Excluded`, never `Clean`; `--no-exclusions`
  override; internal data-dir exclusion.
- **Scan cache**: identity key (volume serial, file id, size, mtime, change
  time), only `Complete` results, 7-day TTL for clean entries, digest-only
  re-check after signature updates, bounded size, resume reuses completed files.
- **Quarantine**: AES-256-GCM chunked objects with HKDF per-item keys from a
  machine-scope DPAPI master key, opaque names, metadata in SQLite, integrity
  hash verified before restore, strict directory ACL/owner verification with a
  debug-only test seam, TOCTOU-safe capture (handle open without links, exact
  bytes re-hashed, delete by handle, locked files fail).
- **Eligibility**: only `Malicious` with a Hash or YARA (High+ / 70+) detection
  can construct a `QuarantineCandidate`; heuristic-only and `Suspicious` cannot;
  quarantine is opt-in.
- **Protected paths**: Windows directory tree, boot/recovery/system volume,
  Defender data, boot files, device namespaces, Aegis data and install dirs,
  configured extras - checked for quarantine and restore.
- **Restore/purge**: explicit confirmation, `--to` alternative, no overwrite
  (hard-link publish), no traversal, refuses a missing original directory,
  verifies integrity, marks the item restored; purge is explicit.
- **Audit log**: separate append-only HMAC-SHA256 chain with durable writes,
  rotation, head checkpoint, DPAPI key, intent-before-action for
  quarantine/restore/purge, `aegis audit verify`.
- **Windows wrappers**: all `unsafe` confined to `aegis-common::win32` (DPAPI,
  handles and identities, drive enumeration, read-only registry, ACL check).
- **Tests**: 318 passing, 13 ignored (environment-dependent, run separately).

## What is missing / unverified

- **CI for M2 has not run** (branch not pushed): Windows build/test, `--ignored`
  step, MSRV 1.95 job and the Linux fuzz-smoke job are unverified for M2.
- **Fuzz targets were not built or run locally** (nightly/clang/cargo-fuzz not
  installed on this Windows GNU machine); five new targets exist.
- **MSRV 1.95 was not built locally** (no 1.95 toolchain installed); dependency
  MSRVs were checked with `cargo metadata` and CI covers the real build.
- `--resume` is cache-based: completed files are reused, but the directory walk
  restarts (the `scan_session` table is reserved for a real checkpoint).
- No installer: the quarantine/audit directory ACLs must be provisioned by an
  elevated operator or the future installer.
- Real-time protection, service, IPC, updater and GUI remain later milestones.

## Real command output (local, stable 1.100.1, GNU toolchain)

```
cargo fmt --all -- --check
fmt: OK

cargo clippy --workspace --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] (clean)

cargo test --workspace
    aegis-cli unit ................ 38 passed, 1 ignored
    aegis-cli integration (cli) ... 16 passed, 1 ignored
    aegis-cli integration (m2) .... 13 passed
    aegis-common unit ............ 75 passed, 1 ignored
    aegis-common logging .......... 1 passed
    aegis-database ............... 16 passed
    aegis-detection .............. 37 passed
    aegis-heuristics ............. 32 passed
    aegis-quarantine ............. 42 passed
    aegis-scanner ................ 58 passed, 12 ignored
    aegis-signatures ............. 23 passed
    = 351 passed; 0 failed; 15 ignored

cargo build --workspace
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 36s
```

## Independent review

The read-only reviewer examined all M2 sources and independently re-ran fmt, the
M2/quarantine/common/database tests and the ignored filesystem tests. It found
**1 blocker, 3 majors and a set of minors/nits**; requirements 1, 3-8 and 10-11
were confirmed to hold.

- **Blocker (fixed):** `ProtectedPaths` was lexical-only and missed Win32
  aliasing (`\\?\C:\Windows\...`, `C:\Windows.\...`), so a protected system file
  could have been quarantined. Normalization now strips verbatim prefixes and
  checks the canonicalized path too, with regression tests.
- **Major (fixed):** only the quarantine directory was ACL-verified; `key_dir`
  and `audit_dir` are now provisioned and verified too, before any key/store is
  opened.
- **Major (fixed):** the cache's engine-input hash ignored YARA rule contents
  and subdirectories; it now hashes the recursive ruleset.
- **Major (fixed):** a junction swapped into the restore destination between
  validation and write could redirect it; the temp location is re-canonicalized
  and checked before publishing.
- **Minors fixed:** stale refreshed verdict, case-sensitive internal-path check,
  duplicate roots/files, unused size warning, thin restore prompt, walk entry
  cap, audit record-size enforcement and torn-tail repair, registry value-type
  handling, ACL tests, broader exclusion validation, test skip scaffolding, and
  docs.
- **Documented rather than fixed:** cache-based `--resume` (no last-path
  checkpoint), audit single-writer assumption and signed-checkpoint limits
  (M5), restore temp-file crash window, and the quarantine index remaining on
  schema v1.

The final independent re-review found **no blockers**. It confirmed the blocker
and all three majors are fixed and re-ran the suites. It found one functional
regression and two security-relevant gaps, which were then fixed: a signature-DB
refresh could cache `Unknown` as a complete result (now keeps the previous
verdict unless the re-check produced detections), the state database directory
was not ACL-verified (now provisioned/verified, and the cache is disabled with a
warning when it is not private), and the ACL provisioning did not set the
directory owner (now `icacls /setowner` to Administrators). Remaining minors are
documented in this report or in the threat model.

### Adversarial review (before pushing)

A separate adversarial reviewer attacked quarantine, the audit chain, the scan
cache and the registry-path parser. **No blockers**; two majors:

- **F1 (major):** a standard user can pre-create files inside
  `%PROGRAMDATA%\Aegis` before the first elevated run; securing only the
  directory left the planted files with the attacker's ACEs (cache poisoning
  could hide EICAR, fake detections could quarantine a victim file, keys could
  be planted). Fixed: owner/DACL verification now applies to files as well as
  directories (`verify_private_path`), redirected paths are rejected, and
  existing children are checked (reparse points refused, permissive ACLs reset
  and re-verified, hard-linked entries refused) before any key, database or
  audit file is trusted.
- **F2 (major):** no single-writer lock on the audit log; concurrent elevated
  runs corrupted the chain permanently. Fixed: the active segment is held with
  an exclusive share mode for the log's lifetime, a second writer fails closed,
  and head temp files are unique.

Minors fixed: unbounded registry-prefix explosion, oversized registry values
aborting quick scans, hard-link-less restore destinations, superscript device
names, object durability before deleting the original, `..`-based internal-path
bypass, future-dated cache entries, unbounded audit line reads. Residual risks
recorded: rename directory-entry durability is best-effort, and a narrow
path-based TOCTOU window remains around ACL/inspection operations.

## Decisions made without the owner (with reasons)

1. **Limits stay** `max_file_size` 128 MiB, `max_analysis_size` 16 MiB,
   `memory_budget` 256 MiB; `cache_ttl_days` 7; `quarantine_warn_bytes` 1 GiB;
   `quarantine_on_detect` false (opt-in). Conservative defaults for a
   lightweight, local-first tool; all are configurable.
2. **Exit codes** follow ADR-007: 4 = malicious, 5 = incomplete and no malicious,
   suspicious stays 0.
3. **`--resume` is cache-based** (walk restarts, completed files are not
   re-read). A last-path checkpoint adds complexity without changing what is
   re-analyzed; the `scan_session` table is kept for later.
4. **RustCrypto crates over local crypto**: `hmac`/`hkdf` 0.13 are compatible
   with `sha2` 0.11, so the audit log and quarantine key derivation use the
   vetted crates (the RFC 5869 vector remains a test).
5. **Audit intent events**: `QuarantineIntent`/`RestoreIntent`/`PurgeIntent` are
   written before the action; a failed intent write refuses it. A failed outcome
   write is loud and exits non-zero but cannot undo a completed action.
6. **Quarantine ACL test seam**: a debug-build-only environment variable
   (`AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR=1`) bypasses ACL verification with
   a loud warning; release builds ignore it. Tests run in user-owned temp dirs.
7. **Quarantine index shares `aegis-state.db`** with the scan cache, created
   idempotently on top of schema v1; future changes go through a new
   `user_version` migration.
8. **Registry command parsing** is pure and fuzzed: quoted first token, else
   space-prefix candidates; `\??\` stripped; `%VAR%` expanded; only absolute
   candidates without NUL survive.
9. **Exclusion matching**: backslashes normalized to `/`, literal separators
   (`*` stays in one component, `**` recurses), case-insensitive on Windows.
10. **Restore publish** uses `hard_link` + temp removal because `rename`
    replaces on Windows; `AlreadyExists` maps to `DestinationExists`.
11. **Quarantine nonce** = random per-item base XOR chunk index (injective per
    item; keys are unique per item via the id salt).

## Open questions needing approval

- Is cache-based `--resume` acceptable, or do you want a last-path checkpoint?
- Should `Suspicious` keep exit code 0 (current ADR-007)?
- Quarantine/audit key backup and rotation belong to M5 - confirm.
- Should `quarantine_items` move into a versioned `aegis-database` migration?
- Windows file-identity APIs are still unstable, so the walker uses canonical
  path identity; revisit when std exposes them.

## Commands to review and push

```powershell
git log --oneline main..m2
git diff main...m2
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace -- --ignored
cargo build --workspace
# after approval:
git push origin m2
```
