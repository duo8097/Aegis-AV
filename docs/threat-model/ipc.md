# IPC: CLI/UI ↔ privileged service

Covers the authenticated named-pipe boundary (TB1, A8, A7). The service is planned for M3; IPC authentication is an open design question (see `docs/development/decisions.md`). Nothing here is implemented in M0.

## Design assumptions

- The service runs with higher privilege than the CLI/UI. Every request therefore crosses a privilege boundary.
- Named pipes on Windows are a local namespace. Any local process can attempt to create a pipe with a chosen name or connect to one.
- The client is **not** trusted because it is "the Aegis UI" or because it is on the same machine.
- The user's own session is not a security boundary against malware running as that user. A consent dialog protects against accidents, not against AP2.

## Threats

| ID | Threat | Impact | Mitigation | Status |
|---|---|---|---|---|
| IPC-1 | **Pipe squatting / name collision.** An unprivileged process creates the pipe with the expected name before the service does, so clients connect to the attacker instead. | Clients leak commands/status to the attacker; attacker feeds forged results; possible credential or path confusion. | Service creates the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE` and refuses to run if the name is taken; clients verify the server (`GetNamedPipeServerProcessId`, server SID, image path/signature) before sending anything sensitive; server ACL restricts who may create/connect. | Planned (M3/M5) |
| IPC-2 | **Client impersonation.** An unprivileged process connects to the service pipe and sends requests as if it were the UI/CLI. | Privileged actions (quarantine/restore/config changes) performed for an unauthorized caller. | Pipe security descriptor denies connect to unprivileged SIDs (or grants only the intended interactive user, by design); server validates the client token (SID, integrity level, session) on connect and re-checks on each request; deny by default. | Planned (M3/M5) |
| IPC-3 | **Server impersonation of the client.** The service calls `ImpersonateNamedPipeClient` and then opens client-controlled paths or resources with the client token. | Token theft/handles, or the service becomes a confused deputy; attacker gains access to the service's privileges. | Do not impersonate unless a specific operation requires it; if used, validate the client first, revert immediately, never use impersonation for privileged file operations or client-supplied paths; run under a dedicated service account. | Planned (M3/M5) |
| IPC-4 | **Missing or coarse authorization.** Any connected client can request any operation (scan any path, restore any file, change config), or the service checks identity once but not per operation. | Privilege escalation / arbitrary file operations as SYSTEM. | Per-request authorization matrix (operation × caller), least privilege, dangerous operations require an explicit user confirmation and are rate-limited; paths validated and canonicalized server-side; no "run as SYSTEM" primitive exposed to the client. | Planned (M3/M5) |
| IPC-5 | **Message tampering.** A local attacker able to access the pipe modifies requests or responses in transit (e.g., via a squatted pipe or injected handle). | Forged scan results, altered restore/config commands. | Pipe DACL + integrity level; authenticated session (client and server identity checked); message authentication (HMAC/AEAD with a session key) if the transport is not already trusted; server re-validates every field. | Planned (M3/M5) |
| IPC-6 | **Replay.** A previously valid privileged request (restore a file, apply config, update) is captured and re-sent. | Repeated privileged action; undo a security decision; re-enable something the user disabled. | Per-session nonce and monotonic sequence numbers; request IDs with idempotency/deduplication; session expiry; authorization re-evaluated per request; audit correlation. | Planned (M3/M5) |
| IPC-7 | **Malicious message content.** Crafted fields (huge strings, deep nesting, invalid UTF-8, wrong types) trigger a panic, unbounded allocation or logic error in the server. | Service crash (DoS) or memory-safety bug. | Strict schema (`deny_unknown_fields`), maximum message size, length limits per field, no `unwrap`, fuzz the message decoder, return typed errors and keep serving. | Planned (M3) |
| IPC-8 | **Path/command injection through IPC fields.** The client sends `..\..\Windows\System32\...`, a UNC path, a device name or a path to a protected file. | Arbitrary read/write/delete as the service. | Server-side canonicalization, allow-list of roots for scans, deny protected/system paths unless explicitly intended, never pass client strings to a shell; handle-based operations (see [quarantine.md](quarantine.md)). | Planned (M2/M3) |
| IPC-9 | **Denial of service by flooding.** Many connections, oversized messages, slow readers or a client that never reads a response. | Service unavailable, protection stops. | Connection limits, per-client quotas, message size caps, read/write timeouts, backpressure, no unbounded queues; the service must keep core protection running while the IPC endpoint is overloaded. | Planned (M3) |
| IPC-10 | **TOCTOU on identity or authorization.** The client is checked at connect time, but the process/handle is swapped before the operation executes. | Authorization bypass. | Bind authorization to the connection's authenticated identity (token, not process name); do not re-resolve names; perform checks and actions in one privileged context; use handle-based operations. | Planned (M3) |
| IPC-11 | **Repudiation / audit gaps.** Privileged actions are not logged, or the log does not identify the caller, so an abuse cannot be attributed. | No forensics; harder to detect abuse. | Audit each privileged request with caller SID, session, operation, target and outcome; audit log protected from the client (see CFG-10). | Planned (M2/M3) |
| IPC-12 | **Confused deputy through the UI.** The elevated UI accepts a request from an unprivileged source and performs it with the user's or service's authority without a real consent check. | Elevation of privilege via the broker. | Treat UI messages as untrusted; display the exact target to the user; never auto-confirm; consider a separate unelevated UI plus explicit UAC for privileged operations. | Planned (M7) |
| IPC-13 | **Service crash-loop or hang makes protection unavailable.** A bad input, watcher trigger, or bug causes repeated crashes or a "running but dead" service. | Background protection stops; scans/events are missed. | SCM recovery actions (restart with backoff), in-service crash-loop guard that enters safe mode (IPC + audit only, watchers/scheduled scans disabled) after repeated unclean starts, bounded shutdown drain, and health surfaced to event log/IPC status. | Planned (M3) |
| IPC-14 | **Config reload race / partial apply.** A reload happens concurrently with scan/watch/schedule use, or validation fails mid-apply. | Mixed old/new policy, inconsistent enforcement, or running with attacker-influenced partial config. | Reload is atomic: parse + validate a full new config, swap under a lock on success, keep the old config on failure; reject non-reloadable fields (`data_dir`, identity/bindings) at runtime. | Planned (M3) |
| IPC-15 | **Forged quarantine/restore/purge request supplies client-chosen authority.** A client sends a fabricated `FileReport`, path, hash, or verdict to trigger a privileged file action. | Confused deputy: service quarantines/restores/purges the wrong file or acts on untrusted attacker-controlled metadata. | Mutating requests carry server-issued opaque IDs only (detection/item ID); the server resolves its own stored record and re-runs `QuarantineCandidate::try_new` / M2 eligibility before acting; client-supplied reports/paths are never accepted as authority. | Planned (M3) |

## Notes

- **Impersonation is the classic named-pipe bug.** Both directions matter: the server impersonating a malicious client, and a client trusting a malicious server. Validate both ends, and revert impersonation promptly.
- **Pipe ACLs are the first line.** Cryptography on top of a pipe that any user can open is defense in depth, not a substitute for a correct security descriptor.
- **Same-user malware is not stopped by consent.** The service cannot tell the user from malware in the user's session. Only privilege separation and protected storage help against AP2.
- **The authentication mechanism is not decided.** It is listed as an open question in `docs/development/decisions.md`; this document states requirements, not a final protocol.

## Residual risks

| Risk | Status |
|---|---|
| A local administrator can debug/inject into the service or UI. | Accepted; best-effort self-protection later |
| The user can be socially engineered into approving a restore. | Accepted; mitigate with clear UI and re-scan before restore |
| IPC does not exist in M0, so all controls are design only. | Accepted for M0 |
