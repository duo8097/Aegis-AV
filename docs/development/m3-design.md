# M3 — Background Protection (Design Only)

Status: **design draft for owner review; no implementation code in this PR/branch**.
Scope: PLAN.md M3 ("Windows Service, file event monitoring, process monitoring,
scan scheduling, background protection, service recovery"). This document decides
*how* M3 is built so implementation can be split into small, reviewable changes
without re-litigating security boundaries.

This is a design, not a commitment to ship every idea in M3. Items marked
**Deferred** are intentionally outside M3.

## 0. Goals / non-goals

**Goals**
- A Windows service that runs the existing on-demand scan/quarantine engine in
  the background, with a local control surface (CLI/UI) over an authenticated
  named pipe.
- On-access *notification*: detect suspicious/malicious writes and executions
  with user-mode signals, record them, and surface them. **No automatic
  quarantine on access** (see §5).
- A scheduler for quick/full/custom scans that respects resource budgets.
- Service recovery that restarts the service without creating a crash loop or a
  hung, "running but dead" process.
- Every privileged action auditable, fail-closed for authorization, and
  fail-open for system availability (never hang the user's file I/O).

**Non-goals (M3)**
- No kernel minifilter driver, no boot-start ELAM, no WFP callout. (Minifilter
  is a later milestone; M3 must be honest about the gap.)
- No ETW-based detection and no AMSI integration (M4 per PLAN.md / threat model).
- No automatic blocking/quarantine of a file solely because an on-access event
  saw it. Blocking requires a driver/minifilter; M3 is user-mode.
- No cloud, no telemetry, no new network listeners.
- No changes to Defender/Windows Security Center registration (separate, later).

## 1. Service architecture

### 1.1 Process model

- One Windows service, **`AegisService`** (service name) / display "Aegis AV
  Service", implemented in `apps/aegis-service` (currently a stub). The binary
  hosts the SCM service control handler, the worker runtime, and the named-pipe
  IPC endpoint.
- The service process owns: configuration load/reload, scan scheduler, file
  watcher, process watcher, scan worker pool, quarantine store access, audit
  log, and the IPC server. The CLI (`aegis-cli`) becomes a thin IPC client for
  service operations; it retains direct/offline commands only where safe and
  explicitly marked (e.g. `config check` parsing, `version`).
- Single-process, multi-threaded Tokio-free runtime is **not** assumed; prefer a
  small, explicit thread model (bounded worker pool already exists in the
  scanner) plus OS primitives (`ReadDirectoryChangesW` overlapped I/O, SCM
  control events). Rationale: minimal dependency surface for a privileged
  service. (Decision D-10.)

### 1.2 Service identity (least privilege)

**Decision (default, needs owner confirmation): M3 runs as `LocalSystem` with
compensating controls, because a least-privilege virtual account cannot satisfy
the required file-access rights without becoming file-access-equivalent to
SYSTEM.** The long-term hardening target is `NT SERVICE\AegisService` with
narrowly scoped backup/restore privileges (see §1.3).

Rationale (why not a plain virtual service account for M3):
- The service must read arbitrary scan targets and delete/move originals for
  quarantine (§1.3b). A plain `NT SERVICE\AegisService` virtual account lacks
  those rights; granting `SeBackupPrivilege`/`SeRestorePrivilege` makes it
  file-access-equivalent to SYSTEM anyway.
- The M2 private-dir verifier currently allows only SYSTEM and the Administrators
  group (ADR-022); a service SID would also require a verifier/provisioner
  extension (§1.3a). Running as LocalSystem is consistent with the existing
  verifier.

Why LocalSystem is acceptable only with compensating controls:
- LocalSystem is the highest-privilege local identity; a memory-corruption bug
  in parsing/scanning becomes a full-machine compromise. M3 therefore treats
  LocalSystem as *necessary but constrained* and requires the compensating
  controls listed in §1.3 (restricted service DACL, no client impersonation,
  strict IPC authz, data-dir ACL verification, fully-qualified paths, no
  user-writable DLL search, `unsafe` confined to `win32`, no network listeners,
  no auto-quarantine by default, crash-loop safe mode).

Long-term hardening target (post-M3, not an M3 promise):
- Move to `NT SERVICE\AegisService` + `SeBackupPrivilege`/`SeRestorePrivilege`
  enabled only around specific scan/quarantine operations (then dropped), plus
  the narrow service-SID allow-list extension in `win32` for `data_dir`. Record
  as an ADR/hardening follow-up.

Service SID / hardening:
- Enable `SERVICE_SID_TYPE_UNRESTRICTED` (service SID usable in ACLs).
- Set a restrictive service DACL (only Administrators can stop/start/configure;
  users can query status). No unprivileged user may change the service config.
- `RequiredPrivileges` minimal (empty by default; add only with justification).
- Run with `NO_CHANGE` start type configured by the installer, not by the
  service itself.

### 1.3 Service identity vs M2 ACL verifier and file access (honest answer)

This resolves the open tension between §1.2 (least-privilege service account)
and the M2 private-directory model.

#### (a) Passing the M2 private-directory ACL verifier

The M2 verifier (`crates/aegis-common/src/win32.rs::verify_private_path`,
`ensure_private_directory`; ADR-022) accepts **only** `NT AUTHORITY\SYSTEM`
(`S-1-5-18`) and `BUILTIN\Administrators` (`S-1-5-32-544`) as the owner and as
the only principals that may hold write access. Every other SID is rejected.

`NT SERVICE\AegisService` is a **different** SID (a per-service virtual-account
SID, `S-1-5-80-...`, not SYSTEM and not the Administrators group). Therefore:

- As written, the service **cannot pass** the current verifier as owner of
  `data_dir` children, and any ACE granting the service SID write access would be
  rejected by the verifier.
- The service also **cannot provision** directories with the current
  `ensure_private_directory` path as-is, because that path enforces the same
  allow-list.

Options (explicit):
1. **Extend the verifier/provisioner (least-privilege path).** Add the exact
   Aegis service SID as a third allowed principal (and allow it as owner) for the
   Aegis `data_dir` tree only, while keeping "no other principals / owner is a
   trusted principal" invariant. This is a small, isolated change in
   `aegis-common::win32` (per the Phase-0/F split) plus an ADR update. It keeps
   the service non-SYSTEM. *Recommended if the service identity stays a virtual
   account.*
2. **Run as LocalSystem.** SYSTEM already passes the existing verifier; no
   verifier change needed. This gives up least-privilege identity (see below).

**Conclusion for (a):** `NT SERVICE\AegisService` cannot pass the M2 verifier
today. Either extend the allow-list narrowly for the service SID (code+ADR), or
use SYSTEM.

#### (b) Reading arbitrary files for scanning and deleting originals for quarantine

Scanning needs to read target files across the system; quarantine needs to open/
move/delete the original in its source location (user/profile/temp locations).

- A plain `NT SERVICE\AegisService` virtual account has **no special filesystem
  rights** beyond what file ACLs grant it. It cannot read files ACL'd only to
  another user (or only to SYSTEM/Admins), and it cannot delete/move user files
  whose ACLs do not grant it access. Therefore it **cannot** scan arbitrary files
  or quarantine originals in arbitrary user-writable locations.
- Granting `SeBackupPrivilege` (read bypass) and `SeRestorePrivilege`
  (write/delete bypass) makes the account **file-access equivalent to SYSTEM**
  for DACL purposes (SeRestore in particular is powerful). That is not "less
  powerful than SYSTEM" for file access; it is narrowly scoped but still
  extremely powerful.
- Running as **LocalSystem** gives full local file access and passes (a) with no
  code change, but is the highest-privilege local identity.

**Honest conclusion for (b):** the service **cannot** both (i) read arbitrary
files / delete originals for quarantine and (ii) remain "not as powerful as
SYSTEM" with respect to filesystem access. A least-privilege virtual account is
insufficient for M3's stated background-scan/quarantine job.

#### Recommended resolution (safe default, owner must approve)

- **Run the service as `LocalSystem` for M3** (`LocalService`/`LocalSystem`-less
  identities are insufficient for arbitrary file access), because M3 requires
  reading arbitrary scan targets and performing quarantine moves/deletes. This
  satisfies (a) trivially and makes (b) possible.
- Do **not** claim the service is least-privilege; document it as a privileged
  service with compensating controls.
- Compensating controls (required, not optional):
  1. **Minimal privileges in the token** — drop/disable everything not required;
     do not hold `SeDebugPrivilege`, `SeTcbPrivilege`, etc.; enable
     `SeBackupPrivilege`/`SeRestorePrivilege` only around the specific
     scan/quarantine operation if we later move to a service account, otherwise
     N/A under SYSTEM but keep the "least privilege set" discipline.
  2. **Restricted service DACL** — only Administrators can
     start/stop/configure/delete the service; unprivileged users cannot.
  3. **No client impersonation** for filesystem actions (IPC §2.2) — eliminates
     confused-deputy token abuse.
  4. **Strict IPC authz + pipe DACL** — admin-only mutating operations (§2.2/2.3).
  5. **Data-dir ACL verification at startup (fail closed)** and M2
     path/canonicalization/quarantine-eligibility invariants preserved.
  6. **Fully-qualified system paths / no user-writable DLL search** (CFG-17).
  7. **`unsafe` confined to `aegis-common::win32`** (ADR-016); parser/format code
     stays safe Rust; fuzzing on IPC/paths.
  8. **Service SID enabled** (for auditing/ACL targeting) even when running as
     SYSTEM; write-protect service binary/config dirs (Administrators+SYSTEM).
  9. **Crash-loop safe mode** (§1.4) to limit blast radius of a buggy privileged
   process.
  10. **No network listeners; no shelling out to user-controlled paths; no
      auto-quarantine by default** (limits what a compromised/buggy service can
      do).

- **Future (post-M3, preferred long-term):** move to `NT SERVICE\AegisService`
  + `SeBackupPrivilege`/`SeRestorePrivilege` enabled only for bounded scan/quarantine
  operations (and drop immediately after), plus the (a) verifier allow-list
  extension for the service SID on `data_dir`. This reduces steady-state power
  but is still file-access-strong; it requires careful token-handle design and is
  not "free". Record as an M5/hardening follow-up, not an M3 promise.

This updates the recommendation in §1.2 / D-1: for M3 the safe, honest choice is
**LocalSystem with compensating controls**; the virtual-service-account option
remains the long-term hardening target but is **not sufficient for (b) without
backup/restore privileges**.

### 1.4 SCM integration and lifecycle

States: `START_PENDING` → `RUNNING` → (`STOP_PENDING` → `STOPPED`) and
`PAUSE_PENDING`/`CONTINUE_PENDING` only if pause is supported (see §6; default
**no** SCM pause — pausing is internal to the resource manager, not SCM-visible,
to avoid confusing admins).

Startup sequence (fail closed on security, but do not crash-loop blindly):
1. Register service control handler; report `START_PENDING`.
2. Load and validate config from a **trusted** path only (ProgramData data dir
   or an explicit path passed at install, never cwd; reuses M2
   `verify_trusted_source`). On invalid/untrusted config: log to Windows event
   log + stderr, report `SERVICE_STOPPED` with a specific Win32 service error,
   **do not start**. (Fail closed: a privileged service must not run with an
   attacker-controlled config.)
3. Open/create `data_dir` structure and verify private ACLs (M2 rules, extended
   for the service SID). On failure: stop with error (fail closed).
4. Open audit log (fail closed: M2 invariant — no privileged action without a
   durable audit record path).
5. Open scan cache / quarantine DB read-write handles owned by the service.
6. Start IPC server (pipe created with restrictive DACL before accepting).
7. Start scheduler and watchers.
8. Report `RUNNING`.

Shutdown sequence (clean, bounded):
- On `SERVICE_CONTROL_STOP`/`SHUTDOWN`/`PRESHUTDOWN`: report `STOP_PENDING`,
  stop accepting new IPC requests, stop watchers, cancel scheduled scans not yet
  started, drain in-flight scan jobs with a bounded grace period (default 15 s,
  configurable, capped), flush audit log, close handles, report `STOPPED`.
- In-flight scans are cooperative-cancellation aware (scanner already supports
  bounded work units); a scan that does not stop within the grace period is
  abandoned and recorded as `Incomplete/Cancelled` in the audit log — never
  block shutdown indefinitely.

### 1.4 Recovery / crash-loop behavior

SCM recovery actions (configured by installer, documented here):
- First failure: restart after 5 s.
- Second failure: restart after 30 s.
- Subsequent failures: restart after 60 s.
- Reset failure count after 24 h.
- "Enable actions for stops with errors" = enabled, but the service must
  distinguish *clean stop* (exit 0 / no-error stop) from *crash*; config/ACL
  validation failures that are not transient should stop cleanly with a clear
  event-log message (no crash loop).

Crash-loop guard (in-service):
- Record `last_start`/`last_clean_stop` in a small state file under `data_dir`
  (authenticated by existing private-dir rules). If the service starts and exits
  uncleanly N times within M minutes (default N=3, M=10), switch to "safe mode":
  start IPC + audit only, **disable watchers and scheduled scans**, surface a
  health alert. This prevents a bad watcher trigger from thrashing the machine.
- Never auto-disable permanently without an admin-visible signal.

### 1.5 Config reload

- Trigger: `SERVICE_CONTROL_PARAMCHANGE` and/or an authenticated IPC `ReloadConfig` (admin-only).
- Reload is atomic: parse + validate a new config object; on success swap under a
  lock; on failure keep the old config and return/log a structured error. No
  partial apply.
- Reloadable: scan schedules, exclusion list, resource budgets, watcher
  enable/disable, log level.
- Not reloadable at runtime (require restart, enforced): `data_dir` (owns DB/keys/quarantine), service identity/bindings. Reject changes with a clear error.

## 2. IPC (named pipe)

This section makes IPC-1..IPC-12 concrete for M3. The threat model
(`docs/threat-model/ipc.md`) is normative; this is the design.

### 2.1 Transport

- One duplex byte-mode named pipe: `\\.\pipe\AegisService` (final name owned by
  the installer; constant in code). Server creates the first instance with
  `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS` and refuses
  to start if the name is already taken (IPC-1). `PIPE_REJECT_REMOTE_CLIENTS`
  prevents remote (SMB) connections to the pipe.
- One connection per client instance; server supports a bounded number of
  concurrent connections (default 4) with a queue limit; excess refused.
- All I/O has read/write timeouts (default 5 s for a request header, 30 s for a
  body / scan-status stream) to defeat slow-loris (IPC-9).

### 2.2 Security descriptor (DACL) and authentication

- Pipe DACL (deny-by-default): allow `NT SERVICE\AegisService` (server) full;
  allow `BUILTIN\Administrators` connect+read+write; allow `NT AUTHORITY\SYSTEM`
  connect+read+write. **Do not grant broad `Users`/`Everyone` connect** unless a
  specific read-only status operation is explicitly approved; default is
  admin-only for M3 because all meaningful operations are privileged.
  (Decision D-2 — safest default.)
- On connect the server verifies the client with `GetNamedPipeClientProcessId`
  + token inspection (`GetTokenInformation`): SID, integrity level, elevation
  state, session id. The server binds authorization to the *connection's
  authenticated token/SID*, not a process name (IPC-2/IPC-10).
- The client (CLI) verifies the server end before sending sensitive requests:
  `GetNamedPipeServerProcessId`, then verify the server image is the expected
  signed Aegis service binary path (best-effort in M3; Authenticode/signature
  verification is strengthened in M5). Refuse on mismatch (IPC-1/IPC-5).
- No impersonation of the client for filesystem operations (`ImpersonateNamedPipeClient`
  is **not** used). The service performs actions under its own restricted
  identity after an explicit authorization decision (IPC-3 avoided by design).

### 2.3 Authorization matrix (per request, deny by default)

| Operation | Allowed caller | Notes |
|---|---|---|
| `Ping` / `GetStatus` (health, version, queue depth) | Administrators, SYSTEM (and the service itself) | read-only; no secrets |
| `ScanNow` (quick/full/custom) | Administrators, SYSTEM | custom paths canonicalized server-side; exclusion policy applied |
| `GetScanResult` / event stream | Administrators, SYSTEM | |
| `Quarantine` | Administrators, SYSTEM | **admin-only**. Request references a **server-side detection/item ID** (produced and stored by the service), never a client-supplied `FileReport` or path. Service loads its own record and re-runs `QuarantineCandidate::try_new` before acting. |
| `Restore`, `Purge` | Administrators, SYSTEM | **admin-only**. Request references a **server-side quarantined-item ID** (store record produced by the service), never a client-supplied path. Service resolves the action against its own store record. |
| `ReloadConfig` | Administrators, SYSTEM | |
| `SetSchedule` / policy changes | Administrators, SYSTEM | |
| any unknown op / unknown version | nobody | reject |

No "run arbitrary command" or "scan arbitrary device path" primitive. Every path
argument is canonicalized and validated server-side against allowed roots; UNC,
device namespaces, and protected paths follow M2 rules. **Quarantine/restore/purge
never accept client-chosen file content, reports, or target paths as authority** —
the client selects only a server-issued opaque ID; the service owns the record
and the eligibility decision.

### 2.4 Protocol

- Framing: length-prefixed binary frames (`u32` LE length + payload), max frame
  1 MiB, max request body 256 KiB (tunable constant). Reject oversized/zero
  frames before allocation (IPC-7/IPC-9).
- Encoding: versioned, schema-validated messages. **Preferred default:**
  `serde`-deserializable structs with `deny_unknown_fields`, encoded as CBOR or
  JSON with a strict size/shape cap — *but* the exact wire format is an open
  decision (D-3). Whichever is chosen, the decoder is a pure function over bytes
  with no I/O and is fuzzed.
- Envelope: `{ protocol_version: u16, request_id: u64, op: enum, body: ... }`.
  Responses echo `request_id`. Unknown version/fields/op → typed error, connection
  kept (unless framing is broken).
- Replay/idempotency: `request_id` is monotonic per connection; the server
  rejects duplicates and out-of-window ids. Mutating operations (`Quarantine`/
  `Restore`/`Purge`/config writes) carry a one-time server-issued nonce or are
  otherwise made idempotent (restore refuses overwrite, purge is by stable id).
  (IPC-6.)
- **Server-side object references (no client-supplied authority):** quarantine,
  restore and purge requests carry only a server-issued opaque ID (detection ID /
  quarantined-item ID) that the service produced and stored. The server resolves
  the ID to its own record and **re-runs `QuarantineCandidate::try_new` (or the
  equivalent M2 eligibility check) on that server-owned record** before any
  mutating action. A client-supplied `FileReport`, path, hash, or verdict is never
  accepted as the basis for a privileged file action (prevents a forged-report
  confused-deputy attack: IPC-4/IPC-8/Q-16).
- Integrity/confidentiality: the pipe's DACL + local-OS transport is the primary
  control. We do **not** add a custom crypto layer in M3 (complexity risk) unless
  the threat model review demands it; instead we rely on ACL + server/client
  identity verification. (Decision D-4; recorded.)
- Errors: typed, no stack traces, no internal paths leaked to non-admin callers
  (and admins get only safe diagnostics).

### 2.5 Fuzz target

Add `fuzz/fuzz_targets/ipc_message.rs` (name to be confirmed at implementation)
that feeds arbitrary bytes into the frame decoder + message deserializer +
request validator and asserts "no panic / no OOM / bounded allocation". This is
required before enabling the IPC listener by default.

## 3. File monitoring (user mode)

### 3.1 Mechanism

Primary: `ReadDirectoryChangesW` (overlapped I/O, per-volume/directory handle)
for near-real-time notifications. Secondary enrichment (not required for
correctness): USN journal query to reconcile missed events after overflow or
service restart (M3 may ship without USN; see D-5). M4 may add ETW.

The watcher is **user-mode only**. It cannot interpose on opens (no minifilter),
so it cannot block access — only react after the fact.

### 3.2 Event handling

- Watch for: file create, rename, write/size change, close (when available via
  USN/handle tracking), and attribute/security changes that matter to exclusion
  or execution context. Filter out pure-read noise.
- **Debounce/coalesce** per canonical path: collect events for a quiet window
  (default 1500 ms, configurable) and collapse to one scan candidate per path.
  A burst of writes becomes one scan after the last write quiets.
- **Scan only after the writer closes the file.** Strategy: on write/rename
  events schedule a probe; before scanning, attempt to open with
  `FILE_SHARE_READ|FILE_SHARE_DELETE` (no write share) / or wait for a stable
  size+mtime for two probes. If the file is still exclusively locked, retry with
  bounded backoff (e.g. 250 ms, 1 s, 2 s, 5 s, max 30 s total) then defer to a
  "locked files" retry queue (bounded). Never busy-loop.
- **Canonicalize** the path before policy decisions; resolve reparse
  points/junctions with the same no-follow rules as M2 scan/walk (do not scan
  outside the intended root via a link).

### 3.3 Bounded queue and overflow (fail-closed for coverage, fail-open for availability)

- Bounded in-memory queue (capacity by count and by total bytes of path names,
  defaults e.g. 10_000 items / 16 MiB). When full:
  - **drop the individual event** (do not grow memory), BUT
  - **mark the affected root/volume as "dirty — needs rescan"** and record an
    audit/event-log entry. A background reconciliation scan is scheduled for that
    root (rate-limited). **Never silently ignore overflow.** (Decision D-6.)
- The watcher must never block the producer thread on an unbounded queue and must
  never stall the system.

### 3.4 Feedback-loop prevention

- Never scan paths under `data_dir`, the quarantine store, the log directory, or
  the service's own binary/config install directory. Maintain a canonicalized
  "self paths" deny set (reusing/ extending protected-path logic).
- Ignore events generated *by Aegis itself* where identifiable (e.g. our own
  process id performing the write) — but do not rely on PID alone for security,
  only for loop avoidance; the deny set above is the real guard.
- Do not follow reparse points out of a watched root.

### 3.5 Scope and exclusions

- Default watch set: fixed local NTFS volumes' user-writable areas (user
  profiles, ProgramData, temp) — not the whole volume by default. Exact default
  set is an open tuning question (D-7). Admin-configurable.
- **Network paths and removable media:** off by default. If enabled, apply the
  same debounce/bounds and a stricter per-source rate limit; never block on a
  hung network share (all I/O with timeouts). Removable media scanned on
  insertion can be offered (opt-in) but is not default in M3.
- Honor M2 exclusion rules (glob/path exclusions) before enqueueing a scan.

## 4. Process monitoring (user mode, honest limits)

### 4.1 Options available without a kernel driver

| Option | What it gives M3 | Limits |
|---|---|---|
| **Toolhelp snapshot / `EnumProcesses` + `QueryFullProcessImageName` polling** | Periodic view of running processes and image paths; cheap, simple, no special privileges beyond normal. | Polling only (misses short-lived processes); no command line, no parent, no block capability; TOCTOU on image path. |
| **WMI `Win32_ProcessStartTrace` / `__InstanceCreationEvent`** | Event-driven process-start notifications. | Higher overhead/latency, can miss events under load, WMI service dependency, not a security boundary. |
| **`PsSetCreateProcessNotifyRoutineEx` (kernel)** | Reliable, synchronous-ish visibility, can block. | **Requires a signed kernel driver — out of scope for M3.** |
| **ETW (Microsoft-Windows-Kernel-Process, etc.)** | Rich process/file telemetry, low-level. | **M4 per PLAN.md.** Needs careful consumer security and volume control. |
| **AMSI** | Script/content inspection integration. | **M4 per PLAN.md.** |

**M3 choice (default): polling-based process inventory + on-demand image scan, at
a low rate (e.g. every 10 s idle / 30 s active), plus event-driven scans
triggered by file-watcher "new executable written" events.** No WMI dependency
required for correctness. (Decision D-8.)

### 4.2 What M3 process monitoring does

- Maintain a bounded cache of seen process image paths + hashes/identities; when
  a new executable image is observed, enqueue a scan (through the same engine and
  cache as file scans). Use the M2 scan cache to avoid re-hashing unchanged images.
- Optionally record process start metadata (pid, image path, parent pid, user
  SID) for audit correlation — best-effort, not authoritative.
- Never kill or suspend a process in M3. No injection, no hooking.

### 4.3 Honest limitations (must be documented in code/docs)

- A user-mode poller **will miss** short-lived processes (processes that start
  and exit between polls). This is not "real-time protection" against such a
  process. **ETW-based process visibility is planned for M4** to close this gap;
  until then the limitation is accepted and documented.
- A malicious process can masquerade (path/name) or run from a location that is
  scanned later; user-mode cannot prevent execution.
- Without a driver, M3 cannot block process creation, cannot see kernel-only
  activity, and cannot protect itself from an admin/SYSTEM attacker.
- These gaps are precisely why ETW (M4) and a minifilter (later) exist on the
  roadmap; M3 must not claim otherwise.

## 5. Detection policy for on-access/background events

### 5.1 No auto-quarantine on access (default, hard rule for M3)

- An on-access detection **MUST NOT auto-quarantine by default**. It produces:
  1. an audit-log record (M2 audit chain, append-before-report where applicable),
  2. a structured event for the UI/CLI, and
  3. a recommended action (`Quarantine` candidate) only when the finding is
     M2-eligible (see below).
- Rationale: on-access is heuristic/racy in user mode (partial reads, locked
  files, TOCTOU). Auto-quarantine on a false positive can break the system or a
  running app. Quarantine is a user-confirmed (or admin-policy-confirmed, future)
  action through the existing M2 path.
- A future "auto-quarantine on high-confidence known-malicious hash" policy may
  be considered only with owner approval, explicit opt-in, and a rollback path;
  **out of scope for M3 default** (D-9).

### 5.2 Reuse M2 eligibility rules

A background/on-access detection may produce a `QuarantineCandidate` only if it
satisfies the existing M2 type-enforced rules (from
`crates/aegis-quarantine/src/candidate.rs` / design): malicious verdict,
signature/hash/YARA-backed evidence as defined, not heuristic-only, not a
protected system path, path validated/canonicalized, and the file still
matches the scanned identity at action time. The background path MUST call the
same constructor/validation — no parallel "almost the same" eligibility logic.

### 5.3 Reporting

- Every detection becomes an audit event with: timestamp, source (`on_access` |
  `process_watch` | `scheduled_scan` | `manual_scan`), path (sanitized),
  verdict, engine ids/rule ids, file identity hash, and the action taken
  (`none`/`recommended_quarantine`/`quarantined_by_user`).
- Surface to user via IPC status/event stream; CLI `aegis status` / `aegis events`.
- Detections are never dropped silently; if the event channel is full, increment
  a dropped-counter metric and write an audit record (see §3.3).

### 5.4 Fail-open vs fail-closed (argued)

| Situation | Mode | Reason |
|---|---|---|
| Authorization / IPC client identity / DACL check | **fail closed** | Never perform a privileged action for an unauthenticated/unauthorized caller (IPC-2/4). |
| Config/ACL/audit-log integrity at startup | **fail closed** | Running privileged with bad config or no audit is worse than not running. |
| Scan engine error / parser error / timeout on a file | **fail closed for the verdict, fail open for system availability** | Mark the result `Incomplete/Error`, never "clean". But do not block the user's file access and do not hang the watcher. |
| Watcher queue overflow | **fail closed for coverage** (mark dirty, schedule rescan), **fail open for availability** (drop event, don't block). | Never silently ignore; never OOM/hang. |
| Quarantine/restore path validation | **fail closed** | M2 invariant. |
| Service unavailable/crashing | **fail open for user file access** (user-mode watcher cannot block anyway), **fail loud** (event log + health status). | A security service must not make the machine unusable. |
| Update/signature DB load | **fail closed for trust** (use last-known-good verified DB or refuse to mark clean), **fail open for availability**. | Existing M1/M2 stance. |

## 6. Resource manager

### 6.1 Budgets and knobs (configurable, with safe defaults)

| Resource | Default | Hard cap / note |
|---|---:|---|
| Scan worker threads | `min(2, logical_cpus)` background; 1 when on battery | never above configured `scan_workers` (M2 config) |
| CPU priority | `BELOW_NORMAL_PRIORITY_CLASS` / idle-ish worker threads | never raise above normal automatically |
| I/O priority | Very Low / background I/O (Windows `SetPriorityClass`/`SetThreadPriority`/IO priority where available) | best-effort; must not starve foreground apps |
| Per-scan memory budget | honor `config.memory_limit_mb` (M2) | enforced by bounded readers/streaming |
| Watcher queue | 10_000 items / 16 MiB | drop+mark-dirty on overflow |
| Max concurrent file scans | = worker count | bounded |
| Max single-file scan time | 30 s (configurable) | timeout -> Incomplete, never hang |
| Yield/pause | pause background scans when on battery or system CPU > 85% sustained 30 s (sampled) | resume when below 60% for 30 s |

### 6.2 Measurable targets (PLAN.md §7)

PLAN targets (goals, not guarantees): idle RAM 50–100 MB, idle CPU near 0%,
average background CPU < 2%, GUI startup < 2 s. M3 adds:

- **Idle (no active scan, watcher quiet):** working set < 80 MB, CPU < 1% avg
  over 5 min (measure with Performance Counters / `GetProcessTimes` /
  `QueryProcessCycleTime` + `GetProcessMemoryInfo`).
- **Active quick scan of a warm cache:** no foreground UI jank; CPU budget
  respected via priority + worker cap.
- **Watcher burst (10k events):** queue stays bounded, process memory delta < 50 MB,
  no unhandled OOM, dirty-root rescan scheduled.

How to measure (test/bench plan, not run on this machine): a perf harness in a
disposable Windows VM that (a) samples process CPU/RAM at 1 s for 10 min idle,
(b) runs a quick scan over a synthetic tree, (c) generates a file-churn burst and
asserts queue/dirty-root counters. Record numbers in `BENCHMARKS.md` (later).

### 6.3 Isolated scan-worker process (parser sandbox)

**Problem:** M3 runs the service as LocalSystem (§1.3). The scan engine parses
untrusted bytes (PE, YARA, hashes/archives as expanded) in-process; a memory-
corruption bug in a parser therefore becomes code execution as SYSTEM. The M2
threat model already treats parser input as hostile (PAR-*/TB4).

**Design (to implement):** move file parsing/scanning into a short-lived
**scan-worker process** with a restricted token, running inside a Windows Job
object. The privileged service orchestrates; the worker holds no ambient
authority.

- **Process model:** the service spawns a worker per scan batch (or a small
  bounded pool) on demand; the worker exits when idle/after a max lifetime. The
  service never loads untrusted parse results as code; it only consumes a typed
  verdict.
- **Token/privileges:** worker runs under a restricted token (e.g.
  `CreateRestrictedToken` removing privileges / denying Administrators; or a
  low-privilege capability SID). No `SeBackupPrivilege`/`SeRestorePrivilege`, no
  `SeDebugPrivilege`, no service-control rights. It does **not** run as SYSTEM.
- **Job object limits (kill-on-close):** `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`;
  active-process limit; per-process/user-time CPU limit; process and job memory
  commit limit (aligned with `config.memory_limit_mb`); UI restrictions as
  applicable. A runaway/oom worker is killed by the OS, not trusted to
  self-limit.
- **No network:** worker has no network access requirement; enforce via token
  restrictions / firewall policy as feasible and by simply not giving it network
  handles or config. (Defense in depth, not a sole control.)
- **File access by handle only:** the service opens the target file with
  read-only access (and the minimum sharing needed) after its own
  canonicalization/eligibility checks, then passes the **read-only handle** to
  the worker (handle inheritance / `DuplicateHandle`). The worker never receives
  a path to open on its own (prevents TOCTOU/path-redirection inside the worker)
  and cannot delete or modify the source.
- **Minimal IPC protocol (service <-> worker):** length-prefixed, versioned,
  fixed-schema messages over an anonymous pipe / inherited handle (or a
  per-worker named pipe with a restrictive DACL). Request: `{version, job_id,
  file_handle, file_identity_hint(size/mtime), scan_profile, limits}`. Response:
  `{version, job_id, verdict, detections[], engine_errors[], truncated, timings}`.
  Strict size caps, `deny_unknown_fields`, bounded allocations; the decoder is
  fuzzed (same rules as §2.5). No paths, no secrets, no config blobs beyond the
  needed profile/limits.
- **Failure handling:** worker crash/timeout/oversize/malformed reply => verdict
  `Incomplete/Error` (fail closed for the verdict, fail open for system
  availability — §5.4). The service logs+audits the failure and continues; it
  never treats a crashed worker as "clean".

**What it protects against**
- Memory corruption / RCE in parsers (PE/YARA/metadata) while scanning untrusted
  bytes: blast radius becomes the restricted worker, not the SYSTEM service.
- Runaway CPU/memory/handle leaks in parsing: contained by the Job object.
- Worker-initiated filesystem mutation or network exfiltration: no privileges, no
  write handle, no path, no network need.

**What it does NOT protect against (honest)**
- A logic bug that returns a wrong verdict (false negative/positive) — integrity
  of the scan result is a separate problem.
- A kernel exploit from the worker. Kernel is a trust boundary (threat model).
- An attacker who already controls SYSTEM/admin.
- TOCTOU before the service opens/captures the handle (mitigated by the service
  opening the handle after validation, as today).

**Interface to design now (Phase 0, no code yet)**
- `ScanWorker` trait/interface: `scan_handle(handle, limits, profile) -> VerdictResult`.
- `WorkerLauncher` trait (spawn with restricted token + job) so unit tests use an
  in-process fake.
- Message schema (versioned) + decoder/validator as a pure function (fuzz target).
- A Job-object configuration struct (limits) with safe defaults derived from §6.

**M3 vs M3.1 decision**
- **Design now; land in M3.1 (recommended).** Rationale: M3 already carries the
  service+IPC+watcher+policy surface; adding a process-isolation boundary is a
  security win but also a sizable integration/risk item (handle passing, worker
  lifecycle, perf). M3 must ship the correct *policy* and *interfaces* so the
  worker can drop in without reworking the engine. If M3 implementation proceeds
  ahead of schedule, the worker can be pulled into M3 behind a config flag, but
  it is not a blocker for the M3 deliverable.
- **Owner-approved default:** design + interfaces in M3, implementation in M3.1
  (flag-gated). (Record as D-11 below.)

## 7. Self-protection basics (M3) vs M5

**M3 (realistic, user-mode):**
- Service binary/config/data directories ACL'd to service SID + SYSTEM +
  Administrators only (extends M2 private-dir model). Deny write to Users.
- Verify own data dir ACLs at startup (fail closed).
- Audit log is append-only HMAC-chained (M2) — tamper-evident.
- Service DACL prevents unprivileged stop/config changes.
- Do not load DLLs from user-writable paths; use fully-qualified system paths
  for any helper process (reuses M2 `win32` path discipline).
- Detect obvious tamper of `data_dir` ACL/owner and refuse to operate.

**Deferred to M5 (and/or driver milestones):**
- Full anti-tamper (block handle opens to service process/threads, registry
  protection) — requires driver or protected-process/light hardening beyond M3.
- Signed update enforcement / key management (M5).
- ETW/AMSI self-protection integrations (M4/M5).
- Code-signing verification of the on-disk service image on every connect (best-
  effort in M3, hardened in M5).

## 8. Test plan

### 8.1 Unit / deterministic (runs on dev machine / CI, no elevation)

All watchers/scheduler logic behind traits so they can be faked:

```text
trait FileEventSource  { fn poll(&mut self) -> Vec<RawEvent>; }   // fake emits scripted events
trait ProcessSource    { fn snapshot(&self) -> Vec<ProcessInfo>; }
trait Clock/Sleeper    { now(), sleep() }                          // deterministic time
trait Scanner          { scan_path(...) }                          // existing engine, mockable
trait QuarantineApi    { ... }                                     // existing
```

Tests (temp dirs only, no real ProgramData/registry/services):
- Debounce/coalesce: N writes -> 1 scan after quiet window; rename coalesced.
- "Scan after close": locked handle -> deferred retry, then scanned once unlocked.
- Bounded queue overflow: events dropped BUT dirty-root flag set and rescan
  scheduled; counter/audit emitted; no panic/OOM.
- Feedback loop: events under `data_dir`/quarantine/self paths ignored.
- Exclusion honored before enqueue.
- Canonicalization/reparse: symlink/junction escaping watched root is not scanned
  outside root (reuses M2 walk rules).
- Scheduler: missed-run catch-up policy (run once on start vs skip) is explicit
  and tested; no double-run.
- Policy: malicious on-access finding -> audit + event, **no** quarantine call;
  eligible candidate construction uses M2 `QuarantineCandidate` only.
- Config reload: valid swap, invalid keeps old, data_dir change rejected.
- Resource manager: backoff/pause decisions from synthetic CPU/battery signals.
- IPC message decoder/validator: round-trip valid messages; reject oversized,
  unknown op/version/fields, bad framing, non-admin op. (Fuzz target required.)
- **Forged-report / forged-path quarantine request cannot reach the store:**
  a `Quarantine` request carrying a client-supplied `FileReport`/path (or an
  unknown/foreign ID) is rejected; the store/quarantine function is never called.
  A valid server-issued detection ID is accepted only when the server re-runs
  `QuarantineCandidate::try_new` on its own stored record and it is eligible;
  mutating the stored record to ineligible between detection and action causes
  refusal. Same for `Restore`/`Purge`: only server-issued quarantined-item IDs
  resolve, and path/eligibility is re-validated server-side.
- Crash-loop counter: N unclean starts -> safe-mode flag.

### 8.2 Integration (local, no elevation, no service install)

- In-process service harness: start components with fake event sources + real
  scanner over temp dirs; assert end-to-end "file write -> debounce -> scan ->
  detection event -> audit record" with no quarantine side effect.
- IPC loopback over a test pipe name in the per-user namespace (not the real
  service name), with the same framing/ACL-verification code paths that can run
  unelevated (skip SCM-specific parts). Includes the forged-report test: a client
  that sends a fabricated report/path/ID gets a typed authorization/validation
  error and the quarantine store mock records zero calls.
- Assert no temp files outside test root (guard style from M2 tests).

### 8.3 VM / CI-runner-only (MUST NOT run on this machine)

These require Windows service install / SCM / real privileges / real watchers and
must run only in a disposable Windows VM or a dedicated CI runner image that is
explicitly provisioned for it:

1. Install/start/stop/uninstall the service via SCM; verify status transitions.
2. Service runs as `NT SERVICE\AegisService` (or chosen identity) with expected
   SID/privileges — no extra privileges.
3. SCM recovery actions fire on forced crash; crash-loop safe mode engages after
   N failures.
4. Named-pipe DACL: unprivileged user cannot connect / cannot issue admin ops;
   admin can. (IPC-2.)
5. Real `ReadDirectoryChangesW` watches a temp dir: create/modify/rename produces
   exactly one coalesced scan after quiet window.
6. Overflow under a real event storm sets dirty-root and triggers rescan.
7. Locked-file retry behaves on a real exclusive handle.
8. Service clean shutdown drains in-flight scan within grace period.
9. Config reload via SCM paramchange / IPC.
10. `data_dir` ACL enforcement with the real service SID present.
11. Performance sampling (CPU/RAM idle + active) against §6.2 targets.

CI: a dedicated workflow/job, `runs-on: windows-latest` (or self-hosted VM),
**never** on a developer workstation; guarded by a label/path filter; no
privileged steps on fork PRs that can exfiltrate secrets (and no secrets needed).

## 9. Threat-model additions (for owner review)

Additions to `docs/threat-model/` when M3 lands:

- `ipc.md`: confirm IPC-1..IPC-12 mapped to §2; add IPC-13 "service crash-loop /
  hang makes protection unavailable" (mitigation: SCM recovery + safe mode +
  watchdog), IPC-14 "config reload race / partial apply" (atomic swap), and
  IPC-15 "forged quarantine/restore/purge request supplies a client-chosen
  `FileReport`/path to trigger a privileged file action" (mitigation: requests
  reference server-issued opaque IDs only; server resolves its own record and
  re-runs `QuarantineCandidate::try_new` / M2 eligibility on it; never trust
  client-supplied report/path as authority; §2.3/§2.4).
- `foundation.md`: CFG-17 service binary/DLL search-path hijack (fully-qualified
  paths, no user-writable CWD); CFG-18 watcher overflow silently drops coverage
  (dirty-root rescan); CFG-19 service identity over-privileged (virtual service
  account); CFG-20 crash-loop self-DoS.
- `quarantine.md` / `detection`: Q-19 auto-quarantine on false positive (mitigated
  by "no auto-quarantine" default). Q-16 (quarantine of non-malicious/heuristic
  results) remains enforced over IPC by server-side re-validation (§2.4). 
- `parsers.md`: PAR-17 IPC message parser (fuzzed, bounded); PAR-18 parser
  memory-corruption/RCE escalates to SYSTEM when scanning runs in-process in the
  service (mitigation: §6.3 restricted-token job-object scan-worker process,
  read-only handle in / verdict out; worker crash => Incomplete, never clean).

(IDs are provisional until added to the threat-model files.)

## 10. Fuzz targets (M3)

- `ipc_message` (required): frame + decode + validate, bounded alloc.
- `scan_worker_message` (required when §6.3 lands): worker request/response
  decode + validate, bounded alloc, malformed/truncated frames.
- `watcher_path_normalization` (recommended): arbitrary path/rename event
  sequences -> canonicalization/coalesce decisions never panic, never escape root.
- `scheduler_cron` (if cron-like syntax is used): parse/next-fire computation.

All fuzz targets follow M2 rules: no real system paths, no `%PROGRAMDATA%`, no
real malware/EICAR corpus committed; bounded inputs.

## 11. New dependencies (candidates, all need license/MSRV/justification check)

None are approved by this document; each requires an ADR entry and a
`cargo-deny`/license check before use. MSRV remains 1.95 (workspace).

| Need | Candidate | License | Notes / risk |
|---|---|---|---|
| Windows service hosting/control | `windows-service` | MIT/Apache-2.0 | de-facto crate; wraps SCM. Verify MSRV + last release; keep surface minimal. |
| Windows APIs (SCM, pipe security, priority, IOCTL) | `windows-sys` (already in workspace) | MIT/Apache-2.0 | prefer over `windows` for size/compile; extend feature flags narrowly. |
| Named-pipe server helpers | hand-rolled over `windows-sys` | n/a | preferred to avoid a heavy async framework; pipe is simple and security-sensitive. |
| Async runtime | *none* (preferred) / `tokio` | MIT | avoid unless needed; threads + overlapped I/O suffice. Adding tokio is a big dep/compile-cost decision (D-10). |
| File watching | hand-rolled `ReadDirectoryChangesW` over `windows-sys` | n/a | preferred (full control over overflow semantics). `notify` crate is an option but brings cross-platform abstraction we don't need and less control over overflow; evaluate carefully. |

No GPL/AGPL, no `unsafe` outside `aegis-common::win32` (ADR-016).

## 12. IPC / service ADR list (to write when implementing)

- ADR-024 (proposed): M3 service identity is `LocalSystem` (required for
  arbitrary scan/quarantine file access; a plain virtual account cannot pass the
  M2 ACL verifier as-is and cannot access arbitrary files without
  SeBackup/SeRestore = file-access-equivalent to SYSTEM). Compensating controls
  are mandatory (§1.3). Long-term hardening target: `NT SERVICE\AegisService` +
  narrowly scoped/operation-bounded SeBackup+SeRestore + service-SID allow-list
  extension.
- ADR-025 (proposed): IPC is a versioned length-prefixed named-pipe protocol,
  deny-by-default DACL, admin-only in M3, no client impersonation, per-request
  authorization bound to the connection token.
- ADR-026 (proposed): on-access detections never auto-quarantine by default;
  they audit + notify and reuse M2 eligibility for user-confirmed actions.
- ADR-027 (proposed): watcher overflow drops events but marks the scope dirty
  and schedules a bounded rescan (never silent drop).
- ADR-028 (proposed): user-mode process monitoring is polling + watcher-triggered
  image scans; ETW/AMSI deferred to M4, minifilter later.
- ADR-029 (proposed): untrusted-file parsing runs in a restricted-token,
  job-object-limited scan-worker process (no network, read-only handle in,
  verdict-only out); design/interfaces in M3, implementation in M3.1 (D-11).

## 13. Parallel agent split (non-overlapping file ownership)

Phase 0 (lead, sequential, small): confirm ADRs D-1..D-11, record D-1..D-11 as
approved, add service identity constants + extend private-dir verifier allow-list
design, add IPC message types/traits (no implementation), add watcher/scheduler
traits, add scan-worker traits + worker-message schema (§6.3), add threat-model
IDs, add Cargo feature flags. Land interfaces first.

| Phase | Owner | Files (exclusive) |
|---|---|---|
| A | agent | `apps/aegis-service/src/service.rs` (SCM lifecycle) + `apps/aegis-service/src/main.rs` wiring only |
| B | agent | `apps/aegis-service/src/ipc/{mod,server,codec}.rs` + `fuzz/fuzz_targets/ipc_message.rs` |
| C | agent | `apps/aegis-service/src/watch/{mod,dir_watch,debounce}.rs` (no process) |
| D | agent | `apps/aegis-service/src/watch/process.rs` + process cache |
| E | agent | `apps/aegis-service/src/scheduler.rs` + resource manager |
| F | agent | `crates/aegis-common/src/win32.rs` (service-SID allow-list extension, isolated functions) + its tests |
| G | agent | `apps/aegis-cli` IPC client commands (`status`, `scan --background` wiring) |
| H | agent | docs/threat-model updates, ADRs, this design doc updates |

Rules: no two agents edit the same file; shared types live in a Phase-0 module;
integration tests land after A–G merge; VM-only tests in a separate CI job.

## 14. Decisions (D-1..D-10) — APPROVED (owner, 2026-12-30)

All approved with the recommended defaults. Amendments recorded inline.

1. **D-1 Service identity — APPROVED (recommended default):** `LocalSystem` for
   M3 (required by §1.3a/b) with the compensating controls in §1.3. Plain
   `NT SERVICE\AegisService` is insufficient for (b) without SeBackup/SeRestore
   (file-access-equivalent to SYSTEM); `NT SERVICE\AegisService` + bounded
   SeBackup/SeRestore + service-SID allow-list is the post-M3 hardening target.
2. **D-2 IPC audience — APPROVED:** admin-only connections in M3.
3. **D-3 Wire format — APPROVED:** length-prefixed JSON (`deny_unknown_fields`),
   strict size cap; decoder/validator fuzzed.
4. **D-4 IPC integrity layer — APPROVED:** rely on pipe DACL + identity
   verification only (no custom per-message crypto in M3).
5. **D-5 USN journal — APPROVED:** defer USN reconciliation to M3.1;
   `ReadDirectoryChangesW` + dirty-root rescan first.
6. **D-6 Overflow policy — APPROVED:** drop event + mark scope dirty + schedule
   bounded rescan; never silent drop, never block producers.
7. **D-7 Default watch scope — APPROVED:** user profiles + ProgramData + temp
   (user-writable areas) by default; not whole fixed volumes.
8. **D-8 Process monitoring — APPROVED:** polling (+ watcher-triggered image
   scan), no WMI dependency. **Amendment:** document explicitly that polling
   misses short-lived processes; ETW-based process visibility closes this in M4.
9. **D-9 Auto-quarantine on access — APPROVED:** never by default in M3;
   detections audit + notify and reuse M2 eligibility for user-confirmed actions.
10. **D-10 Async runtime — APPROVED:** no async runtime; threads + overlapped I/O.
11. **D-11 Isolated scan-worker process — APPROVED (design now, land M3.1):**
    design the restricted-token + Job-object scan-worker (§6.3) and its
    handle/pipe interface now; implement in M3.1 (flag-gated), not a blocker for
    M3. Worker crash/timeout/malformed reply => `Incomplete/Error`, never clean.

**Amendments (approved, applied to §2.1 / §4.3):** the named pipe is created with
`FILE_FLAG_FIRST_PIPE_INSTANCE` **and** `PIPE_REJECT_REMOTE_CLIENTS` (reject
remote SMB connections); server refuses to start if the name is already taken.
Polling misses short-lived processes; ETW-based process visibility is M4.
