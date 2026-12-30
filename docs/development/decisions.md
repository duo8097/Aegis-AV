# Architecture decisions

Short decision record for Aegis AV. It started with M0 and continues across
milestones; later ADRs may supersede earlier ones. Each entry states the choice
and why the simplest reasonable option was picked.

## ADR-001: One crate per PLAN component, stubs for everything not in M0

`crates/` contains every component named in PLAN.md section 8 and `apps/` contains
the CLI and the service. Only `aegis-common` (errors, configuration, logging) and
`apps/aegis-cli` are implemented in M0; the other crates are empty library stubs.
The WinUI dashboard and the kernel driver are intentionally not created yet.

Why: it fixes the workspace layout once, so later milestones only fill in their
own crate instead of restructuring the repository.

## ADR-002: Rust edition 2021, MSRV 1.85 (superseded by ADR-012)

Superseded on 2026-12-22: the MSRV is now 1.95 (ADR-012). The history below is
kept for context.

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
the main job, 1.95 for the MSRV job), and developers use their installed stable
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
| 0 | Scan completed, no malicious detection (Clean or Suspicious) |
| 1 | Runtime error (invalid/unreadable configuration, I/O) |
| 2 | Reserved for clap usage errors |
| 3 | Command recognized but not implemented |
| 4 | Malicious detected |
| 5 | Scan incomplete (skipped/partial files) and no malicious detection |

Code 2 belongs to clap, so "not implemented" uses 3 instead of colliding with
usage errors. A scan that could not fully analyze its input exits 5, never 0:
skipped or partially scanned files are never reported as clean. Exit code 4 wins
over 5 when a malicious file was found.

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

## ADR-012: MSRV raised to 1.95 for current YARA-X

Decision (project owner, 2026-12-22): raise the MSRV from 1.85 to **1.95**.

Why: the M1 YARA integration uses YARA-X for memory-safe scanning of untrusted
files. Current YARA-X (1.25) requires Rust 1.95; the newest release that still
supported 1.85 was 1.5.0, roughly twenty releases old and less hardened. Aegis AV
is an application, not a library, so a recent MSRV is an acceptable cost. The
`time` 0.3.45 pin is dropped and CI's MSRV job now builds with 1.95.

Consequences: `Cargo.toml` (`rust-version`), the CI MSRV job and this ADR move
together. Dependencies requiring more than 1.95 must be pinned or rejected in
review.

## ADR-013: Bounded fuzz smoke tests in CI

Decision (2026-12-22): CI runs a `fuzz-smoke` job on `ubuntu-latest` with nightly
Rust. It installs `cargo-fuzz`, builds every target in the non-workspace `fuzz/`
crate (`cargo fuzz build`), and runs each target with libFuzzer bounded by
`-runs=2000 -max_total_time=60 -timeout=25 -rss_limit_mb=2048`. The job has a
30-minute ceiling.

Why: fuzz targets are a control only if they run. A short bounded run catches
immediate panics, hangs and build breakage on every pull request without turning
CI into a long-running fuzzing farm. Full fuzzing stays local or scheduled,
where it can run for minutes to hours against a persistent corpus. A Linux
runner is used because the fuzz crate needs nightly/clang, and nothing in M1 is
Windows-specific yet.

Consequences: new targets must be added to the CI loop; a crashing input fails
the pull request. Nightly is required only for the `fuzz/` crate, not for the
workspace. Corpus and artifacts stay gitignored (`fuzz/.gitignore`) and are
never committed.

## ADR-014: A scan requires a provisioned signature database

Decision (2026-12-22): `aegis scan` fails with exit code 1 when the configured
signature database is missing or invalid; it does not silently scan without
hash detection.

Why: an engine that quietly drops a detector would report files as clean
without checking them against known hashes. Failing closed is the only honest
option. YARA rules remain optional because they are an additional layer, not a
replacement for the native database.

## ADR-015: PE extraction scope for M1

Decision (2026-12-22): the M1 PE layer exposes only bounded metadata:
machine, subsystem, timestamp, entry point, image base, per-section name,
sizes, characteristics and entropy, import/export counts, Authenticode
presence, overlay size and a resource summary (data-entry count, depth-limited
flag). It does not retain import/export names, the debug/PDB path, TLS callback
data or resource names/strings, even though `object` can read them.

Why: every string in a PE file is attacker-controlled and becomes a place to
allocate, copy and later log unbounded data. Counts and presence flags are
enough for the M1 heuristics (no imports, unsigned binary, high-entropy
section, large overlay, deep resources), so keeping only bounded data shrinks
the parser's attack surface. Section names are the single exception: they are
kept, truncated to 256 bytes and lossily decoded, because the suspicious-name
heuristic needs them. Section entropy is computed over a bounded sample
(1 MiB per section, 16 MiB per file), because sections can overlap and the
full-slice computation was a CPU amplification vector.

Deferred: richer extraction (PDB path, TLS callbacks, import/export names,
resource strings) returns when a heuristic or report actually consumes it,
with its own bounds and tests.

Also deferred: the YARA rule-set hash manifest. The design says rules stay
files with a hash manifest, but M1 only loads reviewed local rules; the
manifest belongs to the M5 signed-update work, which will cover both the
signature database and the rule set.

## ADR-016: All `unsafe` code lives in `aegis-common::win32`

Decision (2026-12-23): the workspace keeps `unsafe_code = "deny"`. The only
exception is `aegis-common::win32`, which wraps the Windows APIs we need (DPAPI,
file handles and identities, drive enumeration, read-only registry access, ACL
verification) in safe functions with documented invariants. On non-Windows
builds the module provides stubs returning `Unsupported`.

Why: unsafe code is unavoidable for Windows integration, but scattering it
across crates makes review impossible. One audited module keeps the attack
surface visible and lets every parser and detector stay in safe Rust.

Consequences: new Windows functionality goes through `win32`; a crate that
wants its own unsafe block needs a new ADR and owner approval.

## ADR-017: Quarantine encrypts with AES-256-GCM and DPAPI, as defanging

Decision (2026-12-23): quarantined objects are stored as chunked AES-256-GCM
ciphertext under opaque names. Per-item keys are derived with HKDF-SHA256 from a
32-byte master key that is DPAPI-protected in machine scope. Integrity is the
plaintext SHA-256 plus the GCM tags.

Why: stored malware must never be executable in place, and a stolen file must
not be usable directly. This is **defanging, not secrecy**: administrators and
SYSTEM can decrypt by design (they hold the DPAPI scope), which is documented
rather than implied.

Consequences: the master key file and the quarantine directory need strict ACLs
(verified, not assumed); key loss makes items unrecoverable, so keys are part of
the backup story (M5).

## ADR-018: The audit log is an append-only HMAC chain and fails closed

Decision (2026-12-23): security-relevant events go to a separate append-only
audit log with blocking, flushed writes and an HMAC-SHA256 chain (DPAPI-protected
key). Quarantine, restore, purge and configuration changes are refused when
their audit record cannot be durably written.

Why: diagnostic logs are lossy and must stay cheap. An audit trail that drops
records under load is worse than none, because it looks trustworthy. Failing the
action preserves the invariant that a privileged action is either recorded or
not performed.

Consequences: audit bugs block security actions on purpose; `aegis audit verify`
exists to detect a broken chain. Truncation by an attacker with write access is
only fully addressed by M5 signed checkpoints.

## ADR-019: Exclusions are glob patterns on absolute paths, never bare names

Decision (2026-12-23): exclusions use `globset`, matched case-insensitively on
Windows against the requested and canonicalized absolute path. No negation, no
hash exclusions in M2. Every exclusion hit is logged and reported as `Excluded`,
never `Clean`. `--no-exclusions` overrides.

Why: bare-name or relative matching lets a file named `svchost.exe` anywhere be
skipped, and junction/`..` tricks bypass naive prefix checks. Canonicalized
absolute matching closes both. Exclusions are user convenience, not a security
boundary, so they cannot suppress quarantine or restore, and unprivileged IPC may
never set them (M3).

## ADR-020: The scan cache is identity-based with a clean-entry TTL

Decision (2026-12-23): cache entries are keyed by normalized path plus volume
serial, file id, size, last-write time and change time. Only `Complete` results
are stored, and clean entries expire after seven days by default.

Why: mtime alone misses timestamp-preserving modifications; change time and file
id catch renames and metadata edits. Caching Partial/Skipped results would turn
"not analyzed" into "clean" on the next run. The TTL bounds staleness for clean
files when nothing else changed.

Consequences: a signature-database update can re-check cached digests without
rereading files, while rule/engine changes force a rescan (the engine inputs
hash is part of the entry).

## ADR-021: `icacls` provisions private directories in M2

Decision (2026-12-23): the CLI provisions the quarantine, key, audit and state
directories by invoking the OS-resolved `<System32>\icacls.exe` (from
`GetSystemDirectoryW`, never from `%SystemRoot%` or any other environment
variable) with fixed arguments, a cleared environment and the system directory
as its working directory, then verifies owner and DACL independently with
`win32::verify_private_path`.

Why: setting an explicit DACL and owner from Rust would add more unsafe code to
the one audited module; `icacls` is a signed OS component, and the independent
verification catches a failed or partial command.

Long term: moving to `SetNamedSecurityInfoW` (and handle-relative file
operations) in `aegis-common::win32` removes the process-spawn and TOCTOU
windows and is the cleaner fix. Recorded as an open question.

## ADR-022: Private directories trust only SYSTEM and the Administrators group

Decision (2026-12-23): `win32::verify_private_path` accepts write access only
for `NT AUTHORITY\SYSTEM` (`S-1-5-18`) and `BUILTIN\Administrators`
(`S-1-5-32-544`), and the owner must be one of those two. The built-in
Administrator *account* (RID 500, a user SID) is rejected on purpose, as is
every other account, including an administrator's own account.

Why: an administrator's rights are already represented by the Administrators
group ACE; an ACE for an individual account on a service directory is an
anomaly (a pre-created file, a botched installer, or an attacker's leftover),
and failing closed is cheap. Tests:
`win32::tests::private_administrator_directory_is_accepted` and
`win32::tests::administrator_account_ace_is_rejected_on_purpose` (both
`#[ignore]`d because they need elevation; CI runs them).

## ADR-023: System locations come from Win32 APIs, never environment variables

Decision (2026-12-26): the Windows directory and System32 come from
`GetWindowsDirectoryW` / `GetSystemDirectoryW`, the system drive root from the
Windows directory, and `ProgramData` from the expanded `Common AppData` shell
folder with a `<system drive>\ProgramData` fallback (`win32::windows_directory`,
`system_directory`, `system_drive_root`, `program_data_directory`). The
protected-path list, the default data directory and the `icacls` path consume
those functions only.

Why: the protected list and the elevated ACL tool must not trust inheritable
environment variables. A scrubbed environment would otherwise silently drop
`C:\Windows` protection, and a poisoned `SystemRoot` could select an
attacker-planted `icacls.exe` for an elevated process. Tests:
`win32::tests::system_directories_ignore_a_scrubbed_or_poisoned_environment`
and
`tests::protected_paths_ignore_a_scrubbed_or_poisoned_environment` spawn
subprocesses with `SystemRoot`/`windir`/`ProgramData`/`SystemDrive` removed,
poisoned, relative or UNC.

## Open questions (need owner approval)

- Signature database format details and update trust model (M1/M5).
- IPC authentication mechanism for the service (M3/M5).
- Replace the M2 `icacls` provisioning with `SetNamedSecurityInfoW` in
  `aegis-common::win32` (removes a process spawn and a TOCTOU window).

## ADR-024: M3 service identity is LocalSystem with compensating controls

Decision (project owner, 2026-12-30, D-1): the M3 background service runs as
`LocalSystem`. A plain `NT SERVICE\AegisService` virtual account cannot pass the
M2 private-directory verifier as-is and cannot read arbitrary scan targets or
delete/move originals for quarantine without `SeBackupPrivilege` /
`SeRestorePrivilege` (file-access-equivalent to SYSTEM). The long-term hardening
target is `NT SERVICE\AegisService` plus narrowly scoped, operation-bounded
SeBackup/SeRestore and a service-SID allow-list extension.

Why: M3 requires background scan/quarantine access across user-writable
locations, while preserving the M2 fail-closed data-dir ACL model. LocalSystem is
the honest, working default.

Consequences: LocalSystem is treated as necessary but constrained. Compensating
controls are mandatory: restrictive service DACL, no client impersonation,
strict IPC authz, `data_dir` ACL verification at startup (fail closed),
fully-qualified system paths / no user-writable DLL search, `unsafe` confined to
`aegis-common::win32`, no network listeners, no auto-quarantine by default, and
crash-loop safe mode. Privilege separation is not claimed for M3.

## ADR-025: IPC is a versioned, authenticated named-pipe protocol

Decision (project owner, 2026-12-30, D-2/D-3/D-4): service IPC uses one
length-prefixed JSON named-pipe protocol (`deny_unknown_fields`, strict size
caps). The pipe is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and
`PIPE_REJECT_REMOTE_CLIENTS`; the server refuses to start if the name is taken.
Pipe DACL is deny-by-default and admin-only in M3. The server authenticates the
client connection (SID/integrity/elevation/session) and binds authorization to
the connection token per request; the client verifies the server process/image.
No client impersonation for filesystem actions. Message integrity relies on pipe
DACL + identity verification (no custom per-message crypto in M3).

Why: named pipes are local and squattable; IPC crosses a privilege boundary.
Simple, bounded, fuzzable framing plus OS identity checks keeps the attack
surface small.

Consequences: mutating operations require Administrators/SYSTEM and carry
server-issued opaque IDs (never client-supplied reports/paths as authority).
Unknown versions/fields/ops are rejected. The decoder/validator must be a pure,
fuzzed function over bytes.

## ADR-026: On-access detections never auto-quarantine by default

Decision (project owner, 2026-12-30, D-9): user-mode on-access/process-watch
detections in M3 do not auto-quarantine. They emit an audit record and a
structured user-facing event, and may recommend quarantine only when the finding
is eligible under the existing M2 `QuarantineCandidate` rules.

Why: user-mode on-access is racy and cannot block execution; auto-quarantine on a
false positive can break running applications or the system.

Consequences: quarantine remains an explicit, user-confirmed (or future
admin-policy) action through the existing M2 path. Any future high-confidence
auto-quarantine policy requires owner approval, opt-in, and a rollback path.

## ADR-027: Watcher overflow is dirty-marking, never a silent drop

Decision (project owner, 2026-12-30, D-6): file-watcher queues are bounded. On
overflow the watcher drops the individual event, marks the affected root/volume
dirty, records audit/health counters, and schedules a bounded reconciliation
rescan. Producers are never blocked on an unbounded queue.

Why: silent drops create false negatives; blocking or unbounded growth creates
availability problems.

Consequences: coverage degrades safely under bursts (dirty-root rescan) rather
than silently. Overflow is observable in audit/status metrics.

## ADR-028: User-mode process monitoring is polling plus watcher-triggered scans

Decision (project owner, 2026-12-30, D-8): M3 process monitoring uses low-rate
polling (`EnumProcesses`/Toolhelp + image identity) and watcher-triggered scans
for newly written executables, with no WMI dependency for correctness. It records
best-effort metadata for audit correlation and never kills/suspends processes.

Why: this gives simple, low-overhead visibility without a driver. It is not a
claim of real-time blocking.

Consequences: short-lived processes can be missed between polls (documented
limitation). ETW-based process visibility is planned for M4; minifilter/driver
blocking remains later.

## ADR-029: Untrusted parsing moves to an isolated scan worker (design now, M3.1)

Decision (project owner, 2026-12-30, D-11): untrusted-file parsing/scanning is
designed to run in a restricted-token, Job-object-limited scan-worker process.
The privileged service orchestrates; the worker has no network, receives a
read-only handle (no path authority), and returns a typed verdict over a bounded,
versioned IPC message. Interfaces and message schema land in M3; the isolated
worker implementation is flag-gated in M3.1.

Why: M3 runs as LocalSystem, so an in-process parser RCE is a full-machine
compromise. Process isolation contains parser memory-corruption/DoS blast radius.

Consequences: worker crash/timeout/oversize/malformed reply is treated as
`Incomplete/Error`, never clean. The worker does not fix logic/verdict bugs,
kernel exploits, or TOCTOU before the service captures the handle.