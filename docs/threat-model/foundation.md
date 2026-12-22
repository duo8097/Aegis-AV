# Foundation: privileges, configuration, logging and audit

Covers the M0 foundation (CLI, configuration, logging) and the privilege model of the future service. Related: [ipc.md](ipc.md) for the service boundary itself.

**Current state:** configuration loading/validation, logging initialization and the CLI foundation are implemented in M0. The service, its privilege model, protected config/data locations and audit logging do not exist yet, so those mitigations are `Planned`.

## Assets involved

- A3 Configuration, A4 Audit logs, A7 Service privileges, A10 Detection verdicts (cache).

## Threats

| ID | Threat | Impact | Mitigation | Status |
|---|---|---|---|---|
| CFG-1 | A privileged service reads `aegis.json` or `data_dir` from a user-writable location (current directory, user profile), so an unprivileged user can control paths and settings used by SYSTEM. | Privilege escalation: arbitrary file write as SYSTEM via `log_file`, or redirection of the database/quarantine. | Service uses a machine-wide config under `C:\ProgramData\Aegis` (or equivalent) with a restrictive DACL; it never resolves relative paths against the current directory; it validates that config and data paths are not user-writable before use. The CLI may read per-user config but must not pass privileged paths to the service unchecked. | Planned (M3/M5) |
| CFG-2 | A typo or unexpected key in the config is silently ignored, so the operator believes a security setting is active when it is not. | Misconfiguration, weaker protection than intended. | `#[serde(deny_unknown_fields)]` with `#[serde(default)]`: unknown fields are rejected, missing fields use defaults. The schema is strict by design (ADR-004). | Implemented (M0): strict schema enforced on load (service-side path checks remain M3/M5) |
| CFG-3 | `log_file` (or another configured path) points outside the intended directory, through a junction/symlink, or at a reserved device name, causing writes to protected locations or append-to-existing-file abuse. | Arbitrary file write with the service's privileges; log injection into protected files. | Resolve and canonicalize paths; reject reparse points on the path; open with no-follow semantics; require the parent directory to be owned by the service/admin; keep logs under `data_dir` by default. | Planned (M3) |
| CFG-4 | Secrets (private signing keys, API tokens) are placed in `aegis.json` or logs. | Key theft, impersonation of the update source. | Config holds no secrets. Signing keys stay offline; any machine secret uses DPAPI/Windows Credential Manager, never plaintext config. Document that config is not confidential. | Planned (M5) |
| CFG-5 | Log injection: attacker-controlled file names, paths or IPC fields containing newlines/control characters forge or hide audit entries. | Forensic confusion, hiding an attack. | Structured logging (tracing fields), escape/sanitize untrusted values, separate debug logs from security audit records, append-only audit sink with a protected DACL. | Planned (M2/M3) |
| CFG-6 | Logs leak sensitive data (full paths, user names, hashes of private files, file content) or are uploaded. | Privacy loss, contradicts the local-first principle. | Log metadata only, never file content; no automatic upload; documented retention; logs stay local unless the user explicitly exports them. | Planned (M2) |
| CFG-7 | Log growth fills the disk (debug/trace left on, log flooding by an attacker). | Denial of service; update/quarantine failure. | Daily rotation (implemented in M0), retention limit and total size cap, log level default `info`, rate limiting for repeated events. | Partial (M0): daily rotation implemented; retention/size cap and rate limiting not implemented |
| CFG-8 | CLI argument/path injection: paths beginning with `-`, UNC paths, `\\?\` prefixes, `..`, device names (`CON`, `NUL`, `COM1`), wildcards or very long paths are treated as trusted. | Reading/writing unintended locations, confusing the scanner about what was scanned. | Treat every argument as untrusted; support `--`; canonicalize before use; reject device names and reparse-point races where privileged; never build shell command strings. | Planned (M0/M2) |
| CFG-9 | The service runs as LocalSystem with more privileges than it needs, or on an interactive desktop. | Larger blast radius if the service is exploited. | Least privilege: dedicate a service SID, drop unneeded privileges, no interactive window station, restricted job object/token, separate low-privilege workers for scanning. | Planned (M3/M5) |
| CFG-10 | Audit logs are deleted, truncated or edited by an attacker (especially admin malware), or are never written for privileged actions. | Loss of evidence; cannot detect tampering. | Log every privileged action in the service, protected DACL (SYSTEM/Administrators read, service append), backup/forwarding option, hash chaining or signed records where feasible. Admin tampering cannot be fully prevented; treat as best-effort. | Planned (M2/M5) |
| CFG-11 | `data_dir` (default `%PROGRAMDATA%\Aegis`) may be pre-created or replaced by a standard user: `%PROGRAMDATA%` lets users create subdirectories, so the directory can already exist with a weak DACL, the wrong owner, or as a junction before the installer or service uses it. | The service could trust attacker-controlled content: database/quarantine/log replacement, false verdicts, quarantine theft, or a write primitive with service privileges. | The installer must create the directory itself and apply a restrictive DACL (SYSTEM/Administrators full control, Users read-only, no inherited write). Before trusting its contents, the service must open it without following reparse points, verify the owner is SYSTEM/Administrators, verify the DACL grants no write access to non-admins, and fail closed otherwise. Installed deployments set an absolute path; relative values are rejected (M0). | Partial (M0): relative paths rejected and absolute default; installer DACL and owner/permission verification are Planned (M3/M5) |
| CFG-12 | Malformed input triggers a panic (`unwrap`, slice index, integer overflow) in config/IPC/parser code, crashing the service or CLI. | Denial of service, sometimes worse if a panic unwinds through privileged code. | No `unwrap`/`expect` in production code; checked arithmetic; typed errors; fuzz config and message inputs; clippy `-D warnings` in CI. | Partial (M1): policy enforced, per-detector panic isolation, proptests and fuzz targets exist |

## Notes

- **Why strict config:** silently ignoring a misspelled `log_level` in a security product is worse than failing to start. Unknown fields are rejected; see `docs/development/decisions.md` (ADR-004).
- **Why console + file logging:** `log_file: null` is the safe default so running a command does not create files. When set, records go to the console and to a daily-rotating file.
- **Logs are not an audit trail by themselves.** Debug logs are best-effort and can be flooded. Security-relevant events need a dedicated, protected audit record.
- **`%PROGRAMDATA%` is not private by default.** A standard user can create `C:\ProgramData\Aegis` before the installer runs. The presence of the directory is never evidence that it is trustworthy: the installer owns ACL setup, and the service must verify owner and permissions before trusting its contents (CFG-11).
- **The CLI runs with user privileges; the service does not.** Any value crossing from the former to the latter is untrusted (TB1, TB6).

## Residual risks

| Risk | Status |
|---|---|
| Admin/SYSTEM malware can stop the service and delete logs. | Accepted until tamper protection (M5); never fully preventable. |
| A standard user pre-creates `%PROGRAMDATA%\Aegis` with a permissive DACL (or a junction) before installation, and the installer fails to harden or verify it. | Open until the installer sets ACLs and the service fails closed on an owner/DACL mismatch (M3/M5). |
| M0 has no service yet, so privilege separation is only a design. | Accepted for M0 |
| Service privilege separation and protected config/data locations are not implemented yet. | Planned (M3/M5) |
