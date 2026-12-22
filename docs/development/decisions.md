# M0 foundation decisions

Short decision record for the M0 (Foundation) milestone. Each entry states the
choice and why the simplest reasonable option was picked.

## ADR-001: One crate per PLAN component, stubs for everything not in M0

`crates/` contains every component named in PLAN.md section 8 and `apps/` contains
the CLI and the service. Only `aegis-common` (errors, configuration, logging) and
`apps/aegis-cli` are implemented in M0; the other crates are empty library stubs.
The WinUI dashboard and the kernel driver are intentionally not created yet.

Why: it fixes the workspace layout once, so later milestones only fill in their
own crate instead of restructuring the repository.

## ADR-002: Rust edition 2021, MSRV 1.85 (kept honest by CI)

Why: no M0 code needs edition-2024 features, and 2021 keeps the widest toolchain
compatibility.

The dependency graph is held at 1.85: `time` is pinned to `0.3.45` in
`Cargo.lock` because `time` 0.3.46 and newer require Rust 1.88 (it enters through
`tracing-appender`). A plain `cargo update` can silently raise the real MSRV, so
CI runs a dedicated MSRV job that builds the workspace with Rust 1.85. Raising
the MSRV is a deliberate change: update `Cargo.toml`, the CI job and this ADR
together.

## ADR-003: No `rust-toolchain.toml` (revisited)

Originally: the development machine has the GNU toolchain installed but no MSVC
linker, while GitHub's `windows-latest` runner uses MSVC, so pinning one
toolchain would break the other.

Reconsidered: pinning only the channel (`[toolchain] channel = "stable"`) does
not solve that. rustup resolves a bare channel against its host triple, which is
MSVC on a standard install, so the file would break plain `cargo build` on this
machine. Pinning the GNU channel instead would force GNU on the MSVC CI runner.
Decision: still no toolchain file. CI installs its toolchain explicitly (stable for
the main job, 1.85 for the MSRV job), and developers use their installed stable
toolchain (MSVC or GNU). Revisit if the project standardizes on one toolchain.

## ADR-004: Configuration is small, strict and default-filled

`Config` only holds `log_level`, `log_file` and `data_dir` in M0. Parsing uses
serde with `#[serde(default, deny_unknown_fields)]`: missing fields fall back to
defaults, but unknown fields are rejected so typos in a security product's config
fail loudly instead of being silently ignored.

`data_dir` defaults to an absolute path: `%PROGRAMDATA%\Aegis` when available
(`$XDG_DATA_HOME/aegis`, `$HOME/.local/share/aegis` or the temp directory as
fallbacks). It must be absolute when configured: a relative value is rejected, so
nothing is ever resolved against the current working directory. Installed
deployments are expected to set it explicitly (for example `C:\ProgramData\Aegis`).

A relative `log_file` is resolved against `data_dir` (`Config::log_file_path`),
never against the cwd. An absolute `log_file` is used unchanged.

## ADR-005: File logging is opt-in

`log_file` defaults to `null`, so the CLI logs to the console only unless a config
enables file logging. When set, logs go to the console and to a daily-rotating
file.

Why: running a command should not silently create files under a system directory
before the installer/deployment story exists.

## ADR-006: Logs go to stderr, command output to stdout

Why: keeps `aegis version` and `aegis config check` output pipe-able while
diagnostics stay visible.

## ADR-007: Exit codes are explicit and non-overlapping

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Runtime error (invalid/unreadable configuration, I/O) |
| 2 | Reserved for clap usage errors |
| 3 | Not implemented (`aegis scan` in M0) |
| 4 | Reserved for "threat detected" (future scanner) |

Code 2 belongs to clap, so "not implemented" uses 3 instead of colliding with
usage errors. `aegis scan` reports "not implemented" and exits non-zero rather
than pretending to scan.

## ADR-008: Errors are typed enums in `aegis-common`

`AegisError` and `ConfigError` use `thiserror`; no `anyhow` in library code. CLI
boundaries decide how to print and which exit code to use.

## ADR-009: `unsafe_code` is denied workspace-wide

M0 has no unsafe code. Platform/Windows and (future) driver crates can opt in with
a documented local allow when they actually need it.

## ADR-010: CLI wiring

`main` loads and validates the configuration once (from `aegis.json` or
`--config <PATH>`), initializes logging from it, and holds the `LoggingGuard`
until exit. `aegis version` is handled before that setup so it still works with a
missing or broken configuration. `run` is a pure dispatcher that takes the
already-loaded `Config`, which also keeps it testable without touching the global
tracing subscriber.

## ADR-011: MIT license, no libclamav and no bundled ClamAV databases

Decision (project owner, 2026-12-22): Aegis AV keeps its MIT license. It must not
link `libclamav` and must not bundle ClamAV signature databases.

Why: ClamAV is GPL-2.0. Linking it, or redistributing its databases, would impose
GPL obligations on the distributed work and conflict with an MIT release. MIT
keeps the project permissive and lets users combine Aegis with other tools
themselves.

Consequences:

- Detection sources are Aegis-native signatures, YARA rules and our own
  heuristics. No `clamav`/`libclamav` dependency may be added, and no ClamAV
  `.cvd`/`.cld` files may be vendored into the repository or installers.
- Any future ClamAV interoperability (for example reading a database the user
  installed themselves) needs a separate legal review; it must not link GPL code
  or redistribute GPL data.
- Signature provenance and license tracking (PLAN.md section 5) is mandatory for
  every imported signature set.

## Open questions (need owner approval)

- When to raise the MSRV (and drop the `time` 0.3.45 pin).
- YARA library choice for M1 (YARA-X 1.5 keeps MSRV 1.85, current YARA-X needs
  1.95; see the M1 design proposal).
- Signature database format and update trust model (M1/M5).
- IPC authentication mechanism for the service (M3/M5).
