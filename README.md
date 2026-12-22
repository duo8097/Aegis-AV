# Aegis AV

**Lightweight. Protective. Recoverable.**

Aegis AV is an open-source antivirus and endpoint protection project for Windows, written primarily in Rust. It aims to stay light on resources, detect malware in multiple layers, protect the system in real time, and help recover a machine after an infection. It is local-first: no account and no cloud service are required, and files are not uploaded automatically.

See [PLAN.md](PLAN.md) for the full architecture and roadmap.

## Status

**M1 (Detection Engine) implemented, not yet verified by CI. Not production ready.**

M1 is local, on-demand file detection: SHA-256 hashing, a native SQLite signature database, YARA rules through YARA-X, bounded PE metadata parsing, detection aggregation and per-file reports. It adds no real-time protection, quarantine, service or remediation.

As of this writing:

- `aegis scan <path>` is implemented end to end: directory walking, bounded reading and hashing, hash signatures, optional YARA rules, PE heuristics, aggregation, per-file reports and the documented exit codes (`0`/`1`/`2`/`3`/`4`/`5`; `3` is reserved for a recognized but unimplemented command).
- The M1 crates (`aegis-scanner`, `aegis-detection`, `aegis-heuristics`, `aegis-signatures`, `aegis-database`) are implemented; the remaining crates are stubs.
- CI has not yet run against this M1 state, so treat it as implemented but unverified until the pipeline is green.

Do not rely on Aegis AV to protect a machine today.

The Windows service, kernel driver and dashboard described in PLAN.md are planned, not implemented.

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

| Command | Behavior |
|---|---|
| `aegis version` | Prints the CLI version. |
| `aegis config check` | Loads and validates the JSON configuration and reports the result. With no `--config`, a missing `aegis.json` falls back to built-in defaults; with `--config <PATH>`, a missing file is an error even if it is named `aegis.json`. It also initializes logging, so a configured log sink must be usable. |
| `aegis scan <path>` | Scans a file or directory and prints a per-file report plus a summary, then exits with the scan status (see below). A signature database and its sidecar manifest must be provisioned: a missing or invalid database is a runtime error (exit `1`), not a scan without hash detection. |

Exit codes:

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
| `data_dir` | absolute path string | `%PROGRAMDATA%\Aegis` on Windows (absolute fallback elsewhere) | Directory for persistent Aegis data (logs, database, quarantine in later milestones). Must be absolute. |
| `max_file_size` | byte count (u64) | `134217728` (128 MiB) | Hard cap for streamed hashing and signature lookup. Larger files are reported as skipped, never as clean. |
| `max_analysis_size` | byte count (u64) | `16777216` (16 MiB) | Cap for the in-memory buffer handed to the PE and YARA detectors. Must not exceed `max_file_size`. |
| `memory_budget` | byte count (u64) | `268435456` (256 MiB) | Memory budget shared by all scan workers. Must be at least twice `max_analysis_size`. |
| `yara_rules_dir` | path string or `null` | `null` | Directory containing YARA rules. `null` disables YARA detection. A relative path is resolved against `data_dir`. |
| `signature_db` | path string or `null` | `null` | Signature database file. `null` uses `<data_dir>/signatures/aegis.db`. A relative path is resolved against `data_dir`. |
| `follow_links` | boolean | `false` | Whether directory walks follow symbolic links, junctions and other reparse points. |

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
  "follow_links": false
}
```

An empty object (`{}`) is valid and uses all defaults. `data_dir` must be absolute: a relative value is rejected, so nothing is resolved against the current working directory. Relative `log_file`, `signature_db` and `yara_rules_dir` values must stay inside `data_dir`.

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
- [docs/security/detection-policy.md](docs/security/detection-policy.md) — verdict, incomplete-scan and exit-code policy.
- [docs/development/fuzzing.md](docs/development/fuzzing.md) — fuzz targets and how to run them.
- [docs/threat-model/README.md](docs/threat-model/README.md) — threat model overview.
- [docs/development/decisions.md](docs/development/decisions.md) — architecture decision record.

## License

MIT. See [LICENSE](LICENSE).
