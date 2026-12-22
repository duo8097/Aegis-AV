# M1 Detection Engine - design

Status: approved design (2026-12-22). Scope: PLAN.md M1 - SHA-256 hashing, native
signature database, YARA integration, PE metadata parsing, detection aggregation
and detection reports. No real-time protection, quarantine or service.

## Goals and non-goals

- Goal: `aegis scan <path>` produces an honest per-file report.
- Goal: every scanned byte is treated as attacker-controlled.
- Non-goal: remediation. M1 only detects and reports; it never deletes, quarantines
  or blocks.

## Decisions

| Topic | Decision |
|---|---|
| MSRV | Rust **1.95** (ADR-012); current YARA-X is the driver |
| License | MIT; no libclamav, no ClamAV databases (ADR-011) |
| PE parser | `object` 0.41 (Apache-2.0 OR MIT, MSRV 1.85) behind our own bounded extraction layer |
| YARA | `yara-x` 1.25 (BSD-3-Clause, MSRV 1.95) |
| SHA-256 | `sha2` 0.11 (MIT OR Apache-2.0) |
| Signature store | SQLite through `rusqlite` 0.44 with bundled SQLite (MIT; SQLite is public domain) |
| Bootstrap | `aegis scan` requires a provisioned signature database; a missing or invalid database exits 1 instead of scanning without hash detection |
| Property tests | `proptest` 1.12 (MIT OR Apache-2.0) |
| Fuzzing | `cargo-fuzz` + `libfuzzer-sys` in a separate non-workspace crate |

Licenses are permissive and compatible with the MIT release. Every dependency
carries its license in the lockfile metadata and must be reviewed when upgraded.

## Shared interfaces (`aegis-common`)

```rust
pub struct Sha256Digest([u8; 32]);   // hex Display/FromStr, serde as hex
pub enum Severity { Info, Low, Medium, High, Critical }
pub struct Confidence(u8);           // 0-100, clamped at construction
pub enum DetectionSource { Hash, Yara, Heuristic }
pub struct Detection {
    pub rule_id: String,
    pub name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub source: DetectionSource,
    pub description: String,
}
pub enum Verdict { Clean, Suspicious, Malicious, Unknown }
pub enum ScanStatus { Complete, Partial, Skipped }
pub struct FileReport {
    pub path: PathBuf,
    pub sha256: Option<Sha256Digest>, // None when the file could not be read
    pub size: Option<u64>,
    pub status: ScanStatus,
    pub verdict: Verdict,
    pub detections: Vec<Detection>,
    pub errors: Vec<String>,
}
```

## Detection contract (`aegis-detection`)

```rust
pub struct ScanInput<'a> { pub path: &'a Path, pub data: &'a [u8], pub sha256: Sha256Digest }
pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError>;
}
pub struct DetectionEngine { /* Vec<Box<dyn Detector>> */ }
impl DetectionEngine {
    pub fn register(&mut self, detector: Box<dyn Detector>);
    pub fn scan(&self, input: &ScanInput<'_>) -> EngineOutcome; // infallible
}
pub struct EngineOutcome {
    pub detections: Vec<Detection>,
    pub status: ScanStatus,
    pub verdict: Verdict,
    pub errors: Vec<String>,
}
```

A failing detector sets `status = Partial` and records an error; it never aborts
the other detectors and never yields `Clean`.

## Verdict policy

1. `Malicious` requires at least one non-heuristic detection (Hash or Yara) with
   severity >= High and confidence >= 70.
2. Heuristic detections can raise a result to `Suspicious` at most. A
   heuristic-only result is never `Malicious` (PLAN.md: no destructive action
   based solely on heuristics).
3. Any detection with severity >= Medium (or any Malicious-eligible one without
   the confidence threshold) yields `Suspicious`.
4. If `status != Complete` and the verdict would be `Clean`, the verdict is
   `Unknown`. **A skipped or partial file is never reported as Clean.**
5. Exit code priority: malicious (`4`) > incomplete (`5`) > success (`0`).

## Scan status

| Status | Meaning |
|---|---|
| `Complete` | Every applicable detector ran on the whole file |
| `Partial` | At least one detector errored or was skipped for this file, others ran |
| `Skipped` | Nothing was analyzed: too large, unreadable, non-regular, excluded by an explicit policy (walk-level reparse-point exclusions are informational, see below) |

Reasons are always recorded in `errors` (e.g. `file exceeds max_file_size`,
`yara: scan timed out`, `read: access denied`).

## Resource limits (defaults, all configurable)

| Field | Default | Purpose |
|---|---|---|
| `max_file_size` | 128 MiB | Hard cap for streamed hashing; larger files are `Skipped` |
| `max_analysis_size` | 16 MiB | Cap for the in-memory buffer handed to PE/YARA detectors |
| `memory_budget` | 256 MiB | Global budget across workers |
| `follow_links` | false | Directory walk policy |

Concurrency is derived, not configured: `workers = clamp(memory_budget /
(2 * max_analysis_size), 1, available_parallelism)`. The factor 2 accounts for the
read buffer plus parser/YARA overhead. Validation requires every size limit to
be positive, `max_analysis_size <= max_file_size` and
`memory_budget >= 2 * max_analysis_size`.

Files between `max_analysis_size` and `max_file_size` are hashed and checked
against hash signatures, but PE/YARA analysis is skipped: the report is `Partial`,
never `Clean`.

## Native signature database

SQLite, opened read-only with prepared statements, `trusted_schema=OFF` and
defensive mode; an unknown `user_version` is rejected.

```sql
PRAGMA user_version = 1;
CREATE TABLE metadata (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;                -- format_version, database_version, generated_at,
                               -- source, signature_count, content_sha256
CREATE TABLE signatures (
  id            INTEGER PRIMARY KEY,
  sha256        BLOB NOT NULL UNIQUE CHECK (length(sha256) = 32),
  name          TEXT NOT NULL,
  severity      INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 4),
  confidence    INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  source        TEXT NOT NULL,
  first_seen    INTEGER,
  last_verified INTEGER
);
CREATE INDEX signatures_sha256 ON signatures(sha256);
```

M1 verifies the database SHA-256 against a sidecar manifest before opening it;
M5 adds Ed25519 signatures and rollback protection. Updates are atomic (temp
file, fsync, rename); the previous database survives only when the build fails
before publication, since the rename replaces it. A retained `.previous` copy
for rollback belongs to the M5 update design. YARA rules stay
files under `rules/yara/`; the hash manifest for them is **not** implemented in
M1 and is deferred to the M5 signed-update work (ADR-015), which will sign the
rule set together with the signature database. Provenance and license of every
imported signature set are mandatory metadata.

## PE parsing

`object` provides memory-safe structure parsing. Our `aegis-heuristics::pe` layer
extracts, with checked arithmetic and fixed caps: machine, subsystem, timestamp,
entry point, image base, sections (name, sizes, characteristics, entropy),
import/export counts, Authenticode presence, overlay size and a resource summary
(data-entry count and a depth-limited flag). M1 deliberately does not retain
import/export names, the debug/PDB path, TLS callback data or resource strings
(ADR-015): counts and presence flags are what the heuristics consume, and every
retained string is attacker-controlled data. Section names are the one string
kept, truncated to 256 bytes.

Caps: 96 sections, 4096 imports/exports, 256-byte names, resource depth 8.
Section entropy is computed over a bounded sample, never a full raw slice: at
most 1 MiB per section and 16 MiB per file, because sections may overlap and a
crafted header could otherwise force byte counting quadratic in the file size.
Once the total budget is exhausted, later sections report entropy 0 instead of
being read. The parser never recurses without bound and never trusts a size
field before checking it against the remaining buffer.

## YARA

`yara-x` compiles curated rules once at startup and scans with configured limits
(timeout, match cap). Rules are semi-trusted input (curated, reviewed); scanned
files are untrusted. Rule compilation and scanning both get fuzz targets.

## Directory walk policy

- Iterative walk (no recursion), deterministic order, depth cap 64.
- Default `follow_links = false`: symbolic links, junctions and other reparse
  points are **not** traversed. They are reported as excluded (informational),
  not as `Skipped`-incomplete, so a repo containing a symlink does not fail a
  scan. If the user passes a link explicitly, the same policy applies.
- `follow_links = true`: the target is canonicalized and must stay inside the
  scan root (prefix check after canonicalization); a visited set prevents cycles
  (Unix `dev`+`inode`; on Windows canonical-path identity, because the
  volume-serial/file-index APIs are still unstable); depth is still capped.
- Reparse-point detection uses `symlink_metadata` plus, on Windows,
  `FILE_ATTRIBUTE_REPARSE_POINT` (`std::os::windows::fs::MetadataExt`).
- Tests: symlink to a file and to a directory, loop, escape outside the root,
  junction (created with `mklink /J`, skipped if unavailable), and
  `follow_links` on/off. Windows symlink creation may require Developer Mode, so
  those tests skip with a clear message when creation is denied.

## Untrusted input rules

- Open, check regular file, read through `take(max_file_size)`, no mmap.
- Stream SHA-256 in 1 MiB chunks; only one bounded buffer is materialized.
- No `unwrap`/`expect`/`panic!`/raw indexing in production code; checked
  arithmetic; no unbounded allocation from attacker-controlled lengths.
- Per-file isolation in a worker; `catch_unwind` at the boundary is
  defense-in-depth, not a substitute for no-panic parsers.
- A detector panic or error yields `Partial`, never `Clean`.

## Fuzzing

Separate `fuzz/` crate (not a workspace member), nightly toolchain:

- `pe_parse` - arbitrary bytes through the PE extraction layer.
- `yara_compile` - arbitrary bytes as rule text.
- `yara_scan` - arbitrary bytes scanned with a fixed rule set.
- `config_parse` - arbitrary bytes as JSON configuration.
- `manifest_parse` - arbitrary bytes as a signature database manifest.

CI adds a `fuzz-smoke` job on **ubuntu-latest** (nightly): build all targets and
run each for a bounded number of runs/time. Full fuzzing stays local/scheduled.

## Test data

EICAR only, generated at runtime from string fragments so it is never committed
as a file; plus harmless fixtures: handcrafted/minimal PE files (`object::write`
as a dev-dependency), truncated and corrupted variants, and fuzz corpus seeds.
Never real malware.

A signature database and its manifest can be provisioned from a plain hash list
with the development tool `aegis-sigbuild` (`crates/aegis-signatures/src/bin`):
one SHA-256 digest per line, blank lines and `#` comments ignored, duplicates
skipped. It is for tests and local development only, never part of the product
detection path.

Tests that need privileged filesystem setup (creating symlinks/junctions,
denying read access) are `#[ignore]`d with a reason on Windows. CI runs
`cargo test -- --ignored` after the normal suite, so a denied environment fails
the build instead of counting as a pass.

## Parallel work split (Phase 0 interfaces are fixed first)

| Phase | Owner | Work |
|---|---|---|
| 0 | lead | MSRV 1.95, Config fields, shared types, module stubs (`engine.rs`, `yara.rs`, `pe.rs`, ...), workspace deps, ADRs/design doc, build green |
| A | agent | `aegis-database` + `aegis-signatures`: SQLite schema, loader, integrity, tests |
| B | agent | `aegis-heuristics`: PE extraction + heuristics + `pe_parse` fuzz target |
| C | agent | `aegis-detection`: YARA-X wrapper, rule loading, limits + `yara_*` fuzz targets |
| D | agent | `aegis-detection`: aggregation engine and verdict policy in `engine.rs` + tests |
| E | agent | `aegis-scanner`: bounded read, hashing, walker, worker budget; CLI `scan` wiring; EICAR integration tests |
| F | agent | Docs: detection policy, signature provenance, fuzz guide; CI `fuzz-smoke` job |

Agents edit only their files; shared-file changes are reported to the lead, who
integrates, runs fmt/clippy/test/build, and commits.

## Exit codes (updated ADR-007)

| Code | Meaning |
|---|---|
| 0 | Scan completed, no malicious detection (Clean or Suspicious) |
| 1 | Runtime error (configuration, I/O setup, logging) |
| 2 | Reserved for clap usage errors |
| 3 | Command recognized but not implemented |
| 4 | Malicious detected |
| 5 | Scan incomplete (skipped/partial files) and no malicious detection |
