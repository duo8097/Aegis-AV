# M1 Detection Engine - completion report

Date: 2026-12-22
Status: implementation complete locally; CI not yet run for this milestone.

## What is done

- **MSRV 1.95** (ADR-012): `Cargo.toml`, the CI MSRV job and docs updated; the
  `time` 0.3.45 pin was dropped. The dependency graph was checked with
  `cargo metadata`: the highest declared dependency MSRV is 1.95.0 (YARA-X).
- **Shared M1 interfaces** in `aegis-common`: `Sha256Digest`, `Severity`,
  `Confidence`, `DetectionSource`, `Detection`, `Verdict`, `ScanStatus`,
  `FileReport`; `Config` gained `max_file_size`, `max_analysis_size`,
  `memory_budget`, `yara_rules_dir`, `signature_db`, `follow_links` with
  validation and resolution helpers.
- **Signature database** (`aegis-database`, `aegis-signatures`): hardened
  read-only SQLite open, schema v1, metadata and digest lookup, manifest
  verification, deterministic builder with atomic publish.
- **PE parsing and heuristics** (`aegis-heuristics`): bounded `object`-based
  extraction (sections, imports/exports, resources, certificate, overlay) and
  seven conservative heuristics.
- **Detection engine** (`aegis-detection`): detector contract, aggregation with
  heuristic cap and incomplete-never-clean policy, YARA-X integration with
  bounded rule loading, timeouts and match caps, and a fail-closed bootstrap.
- **Scanner** (`aegis-scanner`): deterministic iterative walker with reparse
  point policy, bounded streaming read and SHA-256, worker pool from the memory
  budget, per-file statuses.
- **CLI** (`apps/aegis-cli`): `aegis scan <path>` with per-file report, summary
  and exit codes 0/1/2/3/4/5.
- **Fuzzing**: `fuzz/` targets for config, PE, YARA compile/scan and signature
  manifest parsing; Linux `fuzz-smoke` job added to CI.
- **Docs**: M1 design, detection policy, fuzzing guide, threat model updates.

## What is missing / unverified

- Real-time protection, service, quarantine, GUI, driver: later milestones.
- **CI (including the Linux fuzz-smoke job and the 1.95 MSRV job) has not run
  for M1.** Nothing was pushed, so this is unverified.
- The fuzz targets were not built or run locally (they need nightly + clang and
  `cargo-fuzz`); only the main workspace was verified on stable.
- YARA-X and SQLite fetch/compile is verified on this machine; other machines
  may differ.

## Real command output (local, stable 1.100.1, GNU toolchain)

```
cargo fmt --all -- --check      -> fmt: OK (no diff)

cargo clippy --workspace --all-targets -- -D warnings
    Checking aegis-cli v0.1.0 (D:\Aegis-AV\apps\aegis-cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2m 08s

cargo test --workspace
    17 passed  aegis-cli unit
    14 passed  aegis-cli integration (tests/cli.rs)
    38 passed  aegis-common unit
     1 passed  aegis-common logging integration
     5 passed  aegis-database
    24 passed  aegis-detection
    31 passed  aegis-heuristics
    31 passed  aegis-scanner
    18 passed  aegis-signatures
  = 179 passed, 0 failed

cargo build --workspace
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2m 24s
```

## Decisions made without the owner (with reasons)

_(finalized after the independent review)_

## Open questions needing approval

- Should `Suspicious` keep exit code 0 (current ADR-007) or get its own code?
- When to raise `max_analysis_size` for large installers (default 16 MiB).

## Commands to review and push

```powershell
git log --oneline origin/main..main
git diff origin/main...main
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
# after approval:
git push origin main
gh run watch $(gh run list --workflow ci.yml --branch main --limit 1 --json databaseId --jq '.[0].databaseId')
```
