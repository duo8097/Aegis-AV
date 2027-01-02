# Aegis AV

**Lightweight. Protective. Recoverable.**

Aegis AV is an open-source antivirus and endpoint protection project for Windows, written primarily in Rust. It aims to stay light on resources, detect malware in multiple layers, protect the system in real time, and help recover a machine after an infection. It is local-first: no account and no cloud service are required, and files are not uploaded automatically.

See [PLAN.md](PLAN.md) for the full architecture and roadmap.

## Status

**M0-M2 complete (merged to `main`, CI green). M3 (Background Protection) is in progress. Not production ready. M3 slice 1 (IPC/service host skeleton/watcher backend) is merged into `main` (PR #5 merged at `14263b8`, CI green). The slice 2 design is in `docs/development/m3-slice2-design.md` (merged via PR #7 at `7a1fa63`). Real-time/background protection is NOT active, there is no auto-quarantine on access, and `service.watcher_enabled` defaults to `false` (opt-in, experimental until Slice 3 worker isolation is reviewed).**

- **M0 (Foundation):** Rust workspace, module architecture, configuration, logging, CLI foundation, CI, threat model.
- **M1 (Detection Engine):** local on-demand file detection — SHA-256 hashing, manifest-verified signature database, YARA-X rules, bounded PE metadata/heuristics, detection aggregation.
- **M2 (Scanner and Quarantine):** quick/full/custom scan modes, exclusions, identity-based scan cache, encrypted quarantine with restore/purge (admin-only, M2 eligibility gate), and an HMAC-chained audit log. `aegis scan`, `aegis quarantine ...`, and `aegis audit ...` are implemented; see the command reference below.

M3 (Windows service, file/process monitoring, scheduling, IPC) is being implemented per `docs/development/m3-design.md` (decisions D-1..D-11 approved) and the slice 2 design in `docs/development/m3-slice2-design.md` (merged via PR #7 at `7a1fa63`). Slice 1 is merged into `main`; slice 2 wiring is not landed and real-time protection is still not active. The service/driver/dashboard are not shipped.

Do not rely on Aegis AV to protect a machine today.

## Repository layout

```text
apps/
  aegis-cli/          Command-line interface
  aegis-service/      Windows background service (placeholder, planned M3)
crates/
  aegis-common/       Shared errors, configuration, logging
  aegis-core/         Core engine types
  aegis-scanner/      Scanning
  aegis-detection/    Detection engine
  aegis-signatures/   Signature database
  aegis-heuristics/   Static heuristics
  aegis-quarantine/   Quarantine manager
  aegis-updater/      Update manager
  aegis-recovery/     Recovery engine
  aegis-backup/       Backup integration
  aegis-resource/     Resource manager
  aegis-database/     SQLite persistence
platform/windows/     Windows API integration (process, filesystem, ETW, AMSI; kernel driver planned)
rules/                YARA rules and native signatures
tests/                Unit, integration, detection, performance, compatibility assets
docs/                 Architecture, security, development and threat-model documentation
installer/            Installer (planned)
```

`apps/aegis-cli` and `crates/aegis-common` are implemented, as are the M1 crates (`aegis-detection`, `aegis-heuristics`, `aegis-signatures`, `aegis-database`, `aegis-scanner`); the remaining crates are stubs that fix the workspace layout.

## Requirements

- Windows 10 or 11, x64 (Windows 11 is the primary target).
- Rust stable (the workspace declares MSRV 1.95 in `Cargo.toml`).
- A linker: either the MSVC Build Tools (`link.exe` from Visual Studio Build Tools) or a GNU toolchain.

The repository does not pin a toolchain (`rust-toolchain.toml` is intentionally absent), so the installed stable toolchain is used. See `docs/development/decisions.md` for the reasoning.

## Build and test

```powershell
cargo build --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

Run the CLI directly from the workspace:

```powershell
cargo run -p aegis-cli -- version
```

## CLI usage

The CLI binary is named `aegis`:

```powershell
aegis version
aegis config check
aegis --config <path> config check
aegis scan <path>
```

M1 commands:

| Command | Behavior |
|---|---|
| `aegis version` | Prints the CLI version. |
| `aegis config check` | Loads and validates the JSON configuration and reports the result. With no `--config`, a missing `aegis.json` falls back to built-in defaults; with `--config <PATH>`, a missing file is an error even if it is named `aegis.json`. It also initializes logging, so a configured log sink must be usable. |
| `aegis scan <path>` | Scans a file or directory and prints a per-file report plus a summary, then exits with the scan status (see below). A signature database and its sidecar manifest must be provisioned: a missing or invalid database is a runtime error (exit `1`), not a scan without hash detection. |

M2 commands (scanner and quarantine):

| Command | Behavior |
|---|---|
| `aegis scan <path>` / `aegis scan --path <path> ...` | Custom scan of one or more files or directories. |
| `aegis scan --quick` | Quick scan of `quick_scan_targets` (startup locations, scheduled tasks, temp, Downloads, Desktop, `%PROGRAMDATA%` by default). Registry-derived `Run`/`RunOnce` and service executables are parsed strictly before being scanned. |
| `aegis scan --full [--resume]` | Full scan of all fixed drives (or `full_scan_roots`), incremental and resumable. |
| `aegis scan ... --no-exclusions` | Ignores the configured exclusions for this scan. Excluded files are reported as `Excluded`, never `Clean`. |
| `aegis scan ... --quarantine` | Opt-in: quarantines eligible detections (see below). Equivalent to `quarantine_on_detect: true` for one run. |
| `aegis quarantine list` | Lists quarantined items with id, original path, detection summary and status. |
| `aegis quarantine show <id>` | Shows one item's metadata without decrypting or executing it. |
| `aegis quarantine restore <id> [--yes] [--to <dir>]` | Restores an item after confirmation. Refuses an existing destination or a protected path; `--to` is required when the original directory is gone. `--yes` skips the prompt for scripts. |
| `aegis quarantine purge <id> [--yes]` | Permanently deletes an item after confirmation. This is the secure erase and cannot be undone. |
| `aegis audit verify` | Recomputes the audit log's HMAC chain and reports the verified record count or the first broken sequence. |

Quarantine is opt-in and only eligible for `Malicious` verdicts from a Hash or YARA detection with severity `High` or higher and confidence at least 70. Heuristic-only, `Suspicious`, `Unknown` and `Clean` results are never quarantined. Restore and purge always require explicit confirmation.

Exit codes (unchanged in M2):

| Code | Meaning |
|---|---|
| `0` | Scan completed, no malicious detection (Clean or Suspicious). |
| `1` | Runtime error (configuration, I/O setup, logging). |
| `2` | Reserved for command-line usage errors (reported by clap). |
| `3` | Command recognized but not implemented. |
| `4` | Malicious detected. |
| `5` | Scan incomplete (skipped or partial files) and no malicious detection. |

Code `4` wins over `5`, and `5` wins over `0`: a scan that could not fully analyze its input never exits `0`. Code `3` is reserved for a command that is recognized but not implemented; `aegis scan` is implemented and returns `0`, `1`, `4` or `5`. See [docs/security/detection-policy.md](docs/security/detection-policy.md) for the full verdict and exit-code policy.

## Configuration

Aegis reads JSON configuration from `aegis.json` in the current directory when no explicit path is given; the global `--config <PATH>` option overrides that. All fields are optional; missing fields fall back to defaults, and **unknown fields are rejected** so that typos fail loudly instead of being silently ignored.

| Field | Type | Default | Description |
|---|---|---|---|
| `log_level` | `"trace"` \| `"debug"` \| `"info"` \| `"warn"` \| `"error"` | `"info"` | Minimum severity written to the log sinks. |
| `log_file` | path string or `null` | `null` | When set, logs go to the console **and** to a daily-rotating log file at this path. A relative path is resolved against `data_dir`. When `null`, logging is console-only. |
| `data_dir` | absolute path string | `%PROGRAMDATA%\Aegis` on Windows (absolute fallback elsewhere) | Directory for persistent Aegis data (logs, state database, quarantine, audit logs). Must be absolute. |
| `max_file_size` | byte count (u64) | `134217728` (128 MiB) | Hard cap for streamed hashing and signature lookup. Larger files are reported as skipped, never as clean. |
| `max_analysis_size` | byte count (u64) | `16777216` (16 MiB) | Cap for the in-memory buffer handed to the PE and YARA detectors. Must not exceed `max_file_size`. |
| `memory_budget` | byte count (u64) | `268435456` (256 MiB) | Memory budget shared by all scan workers. Must be at least twice `max_analysis_size`. |
| `yara_rules_dir` | path string or `null` | `null` | Directory containing YARA rules. `null` disables YARA detection. A relative path is resolved against `data_dir`. |
| `signature_db` | path string or `null` | `null` | Signature database file. `null` uses `<data_dir>/signatures/aegis.db`. A relative path is resolved against `data_dir`. |
| `follow_links` | boolean | `false` | Whether directory walks follow symbolic links, junctions and other reparse points. |
| `protected_paths_extra` | array of absolute paths | `[]` | Extra paths that are never quarantined or used as a restore destination (for example a vendor directory). The built-in protection (Windows, boot, recovery, Defender, Aegis's own directories) cannot be removed. |
| `exclusions` | array of glob strings | `[]` | Paths excluded from scans. Matched case-insensitively on Windows against absolute paths; bare file names never match; `**`-style all-matching patterns are rejected. Excluded files are reported as `Excluded`, never `Clean`. |
| `quick_scan_targets` | array of paths | Startup folders, `System32\Tasks`, temp directories, Downloads, Desktop, `%PROGRAMDATA%` | Roots for a quick scan. `%VAR%` references are expanded; missing paths are skipped with a warning. |
| `full_scan_roots` | array of absolute paths | `[]` (all fixed drives) | Roots for a full scan. |
| `quarantine_on_detect` | boolean | `false` | Opt-in automatic quarantine of eligible detections (`Malicious` from Hash/YARA with severity `High`+ and confidence 70+). Heuristic-only results are never eligible. |
| `cache_ttl_days` | integer | `7` | How long a clean scan-cache entry is trusted before it is rescanned. |
| `quarantine_warn_bytes` | byte count | `1073741824` (1 GiB) | Warn when the quarantine store exceeds this size. It only warns; nothing is ever auto-purged. |

Example:

```json
{
  "log_level": "info",
  "log_file": "logs/aegis.log",
  "data_dir": "C:/ProgramData/Aegis",
  "max_file_size": 134217728,
  "max_analysis_size": 16777216,
  "memory_budget": 268435456,
  "yara_rules_dir": "rules/yara",
  "signature_db": "signatures/aegis.db",
  "follow_links": false,
  "exclusions": ["C:/ProgramData/Vendor/*", "**/node_modules/**"],
  "protected_paths_extra": ["D:/VendorData"],
  "quarantine_on_detect": false,
  "cache_ttl_days": 7,
  "quarantine_warn_bytes": 1073741824
}
```

An empty object (`{}`) is valid and uses all defaults. `data_dir` must be absolute: a relative value is rejected, so nothing is resolved against the current working directory. Relative `log_file`, `signature_db` and `yara_rules_dir` values must stay inside `data_dir`. `full_scan_roots` and `protected_paths_extra` entries must be absolute, `quick_scan_targets` entries must not be empty, exclusion patterns are validated at load time (empty, invalid and all-matching patterns are rejected), and `cache_ttl_days` and `quarantine_warn_bytes` must be greater than zero.

`max_file_size`, `max_analysis_size` and `memory_budget` must be positive, `max_analysis_size` must not exceed `max_file_size`, and `memory_budget` must be at least twice `max_analysis_size`. Worker concurrency is derived, not configured: `workers = clamp(memory_budget / (2 * max_analysis_size), 1, available_parallelism)`.

## Roadmap

| Milestone | Summary |
|---|---|
| M0 — Foundation | Rust workspace, module architecture, logging, configuration, CLI foundation, CI/CD, threat model. |
| M1 — Detection Engine | SHA-256 hashing, native signature database, YARA integration, PE metadata parsing, detection aggregation and reports. |
| M2 — Scanner and Quarantine | Quick/full/custom scans, exclusions, quarantine, restore, audit logs. |
| M3 — Background Protection | Windows service, file and process monitoring, scan scheduling, service recovery. |
| M4 — Windows Integration | AMSI, ETW, Windows security integration, minifilter research and prototype, compatibility testing. |
| M5 — Intelligence and Hardening | Threat intelligence, signed database updates, rollback, resource optimization, IPC security, self-protection. |
| M6 — Recovery | System integrity checker, security configuration repair, persistence audit, backup integration, file recovery, recovery verification. |
| M7 — Public Beta | WinUI dashboard, installer, update system, compatibility and performance testing, false-positive evaluation, security audit, public documentation. |

Milestone estimates are development goals, not commitments. See PLAN.md section 9 for details.

## Documentation

- [PLAN.md](PLAN.md) — full project plan.
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and contribution guidance.
- [docs/architecture/m1-detection-design.md](docs/architecture/m1-detection-design.md) — M1 detection engine design.
- [docs/architecture/m2-scanner-quarantine-design.md](docs/architecture/m2-scanner-quarantine-design.md) — M2 scanner, exclusions, quarantine and audit design.
- [docs/security/detection-policy.md](docs/security/detection-policy.md) — verdict, incomplete-scan, exit-code and quarantine-eligibility policy.
- [docs/development/fuzzing.md](docs/development/fuzzing.md) — fuzz targets and how to run them.
- [docs/threat-model/README.md](docs/threat-model/README.md) — threat model overview.
- [docs/development/decisions.md](docs/development/decisions.md) — architecture decision record.

## License

MIT. See [LICENSE](LICENSE).
