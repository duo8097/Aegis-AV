# Aegis AV

**Lightweight. Protective. Recoverable.**

Aegis AV is an open-source antivirus and endpoint protection project for Windows, written primarily in Rust. It aims to stay light on resources, detect malware in multiple layers, protect the system in real time, and help recover a machine after an infection. It is local-first: no account and no cloud service are required, and files are not uploaded automatically.

See [PLAN.md](PLAN.md) for the full architecture and roadmap.

## Status

**M0 (Foundation) only. Not production ready.**

This repository currently contains the project skeleton: a Rust Cargo workspace, shared error/configuration types, and the CLI foundation. There is **no detection engine, scanner, real-time protection, quarantine, updater, or recovery engine yet** — those arrive in later milestones. Do not rely on Aegis AV to protect a machine today.

The signature/rule database, service, kernel driver, and dashboard described in PLAN.md are planned, not implemented.

## Repository layout

```text
apps/
  aegis-cli/          Command-line interface (M0 foundation)
  aegis-service/      Windows background service (placeholder, planned M3)
crates/
  aegis-common/       Shared errors, configuration, logging (M0)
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
docs/                 Development and threat-model documentation (architecture and security docs are planned)
installer/            Installer (planned)
```

Only `apps/aegis-cli` and `crates/aegis-common` have M0 code; the other crates are stubs that fix the workspace layout.

## Requirements

- Windows 10 or 11, x64 (Windows 11 is the primary target).
- Rust stable (the workspace declares MSRV 1.85 in `Cargo.toml`).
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

The M0 CLI binary is named `aegis`:

```powershell
aegis version
aegis config check
aegis --config <path> config check
aegis scan <path>
```

| Command | Behavior in M0 |
|---|---|
| `aegis version` | Prints the CLI version. |
| `aegis config check` | Loads and validates the JSON configuration and reports the result. With no `--config`, a missing `aegis.json` falls back to built-in defaults; with `--config <PATH>`, a missing file is an error even if it is named `aegis.json`. It also initializes logging, so a configured log sink must be usable. |
| `aegis scan <path>` | Placeholder only. It reports that scanning is not implemented and exits with code 3; it does not inspect the path. |

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Success. |
| `1` | Runtime error (invalid or unreadable configuration, I/O failure). |
| `2` | Reserved for command-line usage errors (reported by clap). |
| `3` | Not implemented (`scan` in M0). |
| `4` | Reserved for "threat detected" (future scanner). |

## Configuration

Aegis reads JSON configuration from `aegis.json` in the current directory when no explicit path is given; the global `--config <PATH>` option overrides that. All fields are optional; missing fields fall back to defaults, and **unknown fields are rejected** so that typos fail loudly instead of being silently ignored.

| Field | Type | Default | Description |
|---|---|---|---|
| `log_level` | `"trace"` \| `"debug"` \| `"info"` \| `"warn"` \| `"error"` | `"info"` | Minimum severity written to the log sinks. |
| `log_file` | path string or `null` | `null` | When set, logs go to the console **and** to a daily-rotating log file at this path. A relative path is resolved against `data_dir`. When `null`, logging is console-only. |
| `data_dir` | absolute path string | `%PROGRAMDATA%\Aegis` on Windows (absolute fallback elsewhere) | Directory for persistent Aegis data (logs, database, quarantine in later milestones). Must be absolute. |

Example:

```json
{
  "log_level": "info",
  "log_file": "logs/aegis.log",
  "data_dir": "C:/ProgramData/Aegis"
}
```

An empty object (`{}`) is valid and uses all defaults. `data_dir` must be absolute: a relative value is rejected, so nothing is resolved against the current working directory. A relative `log_file` (`logs/aegis.log` above) is resolved against `data_dir`.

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
- [docs/threat-model/README.md](docs/threat-model/README.md) — threat model overview.
- [docs/development/decisions.md](docs/development/decisions.md) — M0 architecture decision record.

## License

MIT. See [LICENSE](LICENSE).
