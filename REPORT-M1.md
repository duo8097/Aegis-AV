# M1 Detection Engine - completion report

Date: 2026-12-22
Status: implementation complete locally. CI for M1 has **not** run (nothing was pushed).

## What is done

- **MSRV 1.95** (ADR-012): `Cargo.toml`, the CI MSRV job and docs updated; the `time`
  0.3.45 pin was dropped. `cargo metadata` shows the highest declared dependency
  MSRV is 1.95.0 (YARA-X via wasmtime/cranelift).
- **M1 interfaces** in `aegis-common`: `Sha256Digest`, `Severity`, `Confidence`,
  `DetectionSource`, `Detection`, `Verdict`, `ScanStatus`, `FileReport`; `Config`
  gained `max_file_size`, `max_analysis_size`, `memory_budget`, `yara_rules_dir`,
  `signature_db` and `follow_links` with validation and resolution helpers.
- **Signature database** (`aegis-database`, `aegis-signatures`): hardened read-only
  SQLite open, schema v1, manifest-verified loading, digest lookup, deterministic
  builder with atomic publish.
- **Signature dev tool**: `aegis-sigbuild` builds a database + manifest from a text
  file of SHA-256 hashes (`crates/aegis-signatures/src/bin/`).
- **PE parsing and heuristics** (`aegis-heuristics`): bounded `object`-based
  extraction and seven conservative heuristics; bounded entropy sampling.
- **Detection engine** (`aegis-detection`): detector contract, aggregation with
  heuristic cap and incomplete-never-clean policy, per-detector panic isolation,
  digest-only scanning for oversized files, YARA-X integration with includes
  disabled, timeouts and visible match truncation, fail-closed bootstrap.
- **Scanner** (`aegis-scanner`): deterministic iterative walker with reparse-point
  policy, bounded streaming read and SHA-256, memory-budget worker pool, honest
  per-file statuses.
- **CLI** (`apps/aegis-cli`): `aegis scan <path>` with sanitized per-file report,
  summary and exit codes 0/1/2/3/4/5.
- **Fuzzing**: `fuzz/` targets for config, PE, YARA compile/scan and manifest
  parsing; Linux `fuzz-smoke` job in CI.
- **Docs**: M1 design, detection policy, fuzzing guide, threat-model updates,
  ADRs 012-015.

## What is missing / unverified

- Real-time protection, service, quarantine, updater, GUI, driver: later milestones.
- **CI for M1 has not run**, including the Linux `fuzz-smoke` job and the 1.95 MSRV
  job. This is unverified.
- **The fuzz targets were not built or run locally**: they need nightly, clang and
  `cargo-fuzz`, which are not installed here.
- **MSRV 1.95 was not built locally**: no 1.95 toolchain is installed; the declared
  MSRVs were checked with `cargo metadata` and the CI job covers the real build.

## Real command output (local, stable 1.100.1, GNU toolchain)

```
cargo fmt --all -- --check
fmt: OK

cargo clippy --workspace --all-targets -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 31.43s

cargo test --workspace
    aegis-cli unit ................ 19 passed
    aegis-cli integration ......... 16 passed, 1 ignored
    aegis-common unit ............ 39 passed
    aegis-common logging ........... 1 passed
    aegis-database ................ 5 passed
    aegis-detection .............. 37 passed
    aegis-heuristics ............. 32 passed
    aegis-scanner ................ 26 passed, 12 ignored
    aegis-signatures ............. 23 passed
    = 198 passed; 0 failed; 13 ignored

cargo test --workspace -- --ignored
    12 scanner tests passed (7 symlink, 2 ACL, 2 excluded-reparse, 1 ACL scan)
     1 CLI symlink-root test passed
    = 13 passed; 0 failed
    (the junction test is not ignored and runs in the normal suite)

cargo build --workspace
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 30s
```

The 13 ignored tests really executed and passed on this machine.

## Independent review

- Review 1 found 1 blocker (walker swallowed root errors and exited 0), 2 majors
  (hash detectors never saw files above the analysis limit; the signature manifest
  was not verified on the scan path) and several minors. All were fixed and are
  covered by tests.
- Final re-review: **no blockers, no majors**. The two remaining minors (README
  budget rule, YARA truncation still reported Complete) were fixed; the nits are
  documented or accepted for M1.

## Decisions made without the owner (with reasons)

1. **Default limits**: `max_file_size` 128 MiB (streamed hashing), `max_analysis_size`
   16 MiB (in-memory), `memory_budget` 256 MiB. The owner asked to lower the old
   256 MiB value and add a global budget; 16 MiB covers typical executables and
   documents, and the budget allows at most 8 workers (2 x 16 MiB each).
2. **Exit code 5 for incomplete scans**, `Suspicious` keeps exit 0, and malicious
   (4) wins over incomplete (5). The owner reserved 4 for malicious and asked for a
   distinct incomplete code; 5 is the next free value and a suspicious result is
   not a confirmed threat.
3. **Manifest sidecar convention** `<database>.manifest`, required before scanning
   (ADR-014). No config field was requested, and a missing manifest is treated as
   untrusted (fail closed).
4. **Signature DB content digest** is a canonical digest of version + records; the
   manifest carries the file SHA-256, because a file cannot contain its own hash.
5. **Files above `max_analysis_size`** use `DetectionEngine::scan_digest`: hash
   detectors still run, content detectors are skipped, and the result is always at
   least `Partial`. This matches the design ("hashed and checked against hash
   signatures") and can still yield `Malicious`.
6. **Panic isolation per detector** and a `:match-limit` marker convention: a
   panicking or truncating detector makes the file `Partial` but keeps earlier
   detections.
7. **PE caps**: 96 sections, 4096 imports/exports, 256-byte names, resource depth 8;
   entropy sampled at 1 MiB per section and 16 MiB per file (ADR-015).
8. **YARA mapping**: default severity Medium, confidence 60; `max_matches == 0`
   means unlimited; the per-pattern cap is only set when a cap is configured.
9. **Walker policy**: reparse points are excluded by default and reported
   informationally; `follow_links` uses canonical-path identity on Windows because
   the std volume-serial/file-index APIs are still unstable; unreadable nested
   directories and depth-limit drops become `Skipped` reports; an explicitly
   requested root with no scannable entry exits 5.
10. **Privileged-setup tests are `#[ignore]`d with a reason** instead of silently
    skipping; CI runs `cargo test -- --ignored` so a denied environment fails.
11. **Dev tool schema**: `aegis-sigbuild` names imported records
    `Aegis.Hash.<first 12 hex>`, severity High, confidence 90, provenance
    `aegis-sigbuild`. Simple fixed values are enough for test provisioning; the
    real updater will bring its own metadata.
12. **Fuzzing** runs as a bounded CI smoke test on ubuntu-latest (ADR-013); the fuzz
    crate is outside the workspace.

## Open questions needing approval

- Should `Suspicious` keep exit code 0, or get its own code in a later milestone?
- Are the default limits right for real-world use (16 MiB analysis is low for some
  installers; 128 MiB hashing cap skips very large files)?
- Signature database provisioning: `aegis scan` needs an existing DB + manifest; the
  installer/updater that creates them is M3/M5.
- Deferred and recorded in ADR-015: richer PE extraction (PDB, TLS, import names,
  resource strings) and the YARA rule-set hash manifest.

## Commands to review and push

```powershell
git log --oneline origin/main..main
git diff origin/main...main
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace -- --ignored
cargo build --workspace
# after approval:
git push origin main
gh run watch $(gh run list --workflow ci.yml --branch main --limit 1 --json databaseId --jq '.[0].databaseId')
```
