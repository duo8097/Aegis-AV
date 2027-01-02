# M3 Slice 2 — Watcher/Host Wiring Design (no implementation)

Status: **design draft for owner review; no implementation code in this change**.
Branch: `m3-slice2` (from `main` at merge commit `14263b8`, PR #5 / slice 1 merged).
Depends on: `docs/development/m3-design.md` (D-1..D-11 approved), slice 1 code on `main`
(`apps/aegis-service` IPC/service skeleton + `crates/aegis-common::win32_watch` backend;
**real-time protection is NOT active** until this slice lands and is reviewed).

This document covers Slice 2 only: wiring the watcher into the scheduler/host so the
service can produce *on-access notifications* (scan-after-close, audit, IPC surfacing)
without auto-quarantine. It does **not** implement the scan-worker JobObject (Slice 3 /
D-11) and does **not** add ETW/AMSI/minifilter (M4+).

## 0. Goals / non-goals

**Goals**
- Wire `ReadDirectoryChangesW` (`aegis_common::win32_watch::DirWatcher`) through
  `apps/aegis-service/src/watch/windows_source.rs` -> `watch::debounce::DebouncedWatcher`
  -> scheduler/scan dispatch, with bounded queues and no silent drops.
- Start/stop watcher/scheduler/audit/pipe as one host-orchestrated runtime under SCM
  control and console-dev mode (dev-only pipe name already enforced).
- Enforce the fixed policy: **NO auto-quarantine on access**. Detections are recorded in
  the M2 audit chain and surfaced over IPC as server-owned records; any quarantine action
  remains an explicit admin IPC request that re-runs the M2 eligibility gate.
- Satisfy every item in `FOLLOWUPS-M3.md` "SLICE-2 GATES" with a concrete test and phase.

**Non-goals (Slice 2)**
- No scan-worker process / JobObject (Slice 3, D-11).
- No auto-quarantine on access (D-9, hard rule).
- No ETW/AMSI/minifilter/driver (M4+).
- No new network listeners; no cloud.
- No GUI/dashboard work.
- No changes to Defender/Windows Security Center registration.
- No process-monitor wiring beyond existing polling placeholder unless explicitly pulled
  in by a later small PR (default: keep process monitor disabled/not started in Slice 2
  runtime wiring except preserving existing config fields); rationale: keep slice small.

## 1. Runtime architecture (host orchestration)

### 1.1 Components (all owned by the service host)

`main.rs::run_host` becomes the orchestrator for these long-lived components:

| Component | Owner / type | Responsibility |
|---|---|---|
| `ServiceControl` | existing | stop/state/reload signals; SCM stop + IPC reload. |
| `ConfigCell` | existing | atomic config swap; reload only via trusted verifier. |
| Audit writer | new host-owned handle (`aegis_quarantine::AuditLog` / `aegis_quarantine::store::AuditLog` equivalent) | append-only, HMAC-chained M2 audit; fail closed at startup. |
| Quarantine store handle | real `QuarantineStore` (replaces `ConsoleQuarantineStore` in service mode) | server-side ID resolution + M2 store invariants; no client paths. |
| `ServiceHost<D,Q>` | existing | IPC dispatch; owns detection store + quarantine API; gains audit/scan-status hooks. |
| Pipe server | existing | admin-only named pipe; bounded. |
| Scheduler | existing `scheduler::Scheduler` | due tasks; produces scan jobs (not direct scan). |
| Watcher runtime | new runtime wrapper | owns `ReadDirectoryChangesSource` + `DebouncedWatcher`; emits ready paths/dirty roots. |
| Scan dispatcher | new small module | takes ready paths / scheduled roots, applies policy, opens+verifies handle, calls scanner; records audit event. |
| Worker pool | bounded threads (Slice 2: in-process scan call behind interface; Slice 3 swaps to worker process) | executes scan jobs; never unbounded. |

### 1.2 Startup sequence (fail closed)

Order (service mode / SCM):
1. `ServiceRunState::Starting`; install SCM stop handler bridge (existing).
2. Load trusted config via `host::load_trusted_config` (existing, M2 private-dir checks).
3. Load/persist crash-loop state via `load_persisted_crash_state`/`persist_crash_state`
   (existing). On error => safe mode.
4. Compute canonicalized watcher exclusion roots via `host::watcher_denied_prefixes`
   (existing). On error => safe mode. **No watcher start without this (Gate 3).**
5. Open/verify `data_dir` private structure and open audit log (fail closed; no
   privileged action without durable audit path). Open quarantine store handle (M2
   private dir). Open scan cache/state DB handles as needed (read-write, service-owned).
6. Build `ServiceHost` with real detection store + real quarantine store + audit hook.
7. Start IPC server thread(s) (existing bounded pipe server). Pipe is created before
   accepting; first-instance/squatter protection already in win32 pipe.
8. If `config.service.watcher_enabled` and not safe mode: start watcher runtime.
9. Start scheduler loop/thread (periodic due-check; disabled when safe mode).
10. Report `Running`.

Safe mode (crash-loop or trust failure): do **not** start watcher, do **not** start
scheduler scans, do **not** start scan dispatcher workers. Start only minimal
authenticated admin-only read-only diagnostics IPC (Gate 4 / follow-up) and wait for
stop **only when authentication/pipe DACL/identity verification setup succeeded and is trusted**.
If authentication or ACL setup is what failed, or the pipe cannot be created with the required
security descriptor, do **not** open IPC at all (fail closed); rely on SCM state, Windows event log,
and local audit/state files for diagnostics. Mutating ops return `Unavailable/SafeMode` (typed). No file
scan actions.

### 1.3 Shutdown / SCM STOP / SHUTDOWN / PRESHUTDOWN (clean, bounded)

On stop signal (`request_stop()`, SCM stop, shutdown/preshutdown as already mapped by
win32_service control handler):
1. Set `StopPending`; stop accepting new IPC mutating work (status/ping may answer during
   drain window only if already in-flight; simplest: stop accepting new connections).
2. Stop watcher first (prevents new enqueues): signal watcher thread, cancel
   `ReadDirectoryChangesW` I/O via existing `DirWatcher` cancel path, join watcher thread.
3. Stop scheduler (no new scheduled jobs).
4. Cancel queued-but-not-started scan jobs; mark as `Cancelled` (audit).
5. Drain in-flight scan workers with bounded grace period (default 15_000 ms, from
   service config / capped constant; never infinite). On timeout: mark in-flight scans
   `Incomplete/Cancelled` in audit, detach only as last resort but prefer join-with-timeout
   design; never leave a "running" scan recorded as clean.
6. Flush + seal audit log (M2 chain seal/flush API) and fsync as provided by store.
7. Flush/close quarantine/store/DB handles.
8. Persist clean crash-loop shutdown (`persist_clean_shutdown`) only after clean drain.
9. Report `Stopped`.

### 1.4 Status visibility (required)

Status (IPC read-only, and any local diagnostic surface) must expose, at minimum:
- `service_state` (`Starting/Running/StopPending/Stopped/SafeMode/Degraded` as applicable)
- `watcher_enabled_config` (schema/config value; owner-approved Slice-2 default is `false` — opt-in, documented as experimental; reconsider the default only after Slice 3 worker isolation is reviewed. `crates/aegis-common/src/config.rs` currently still defaults to `true` and will be updated to `false` in a separate tiny PR)
- `realtime_protection_active` (runtime fact; `false` until watcher+dispatch actually started; must not be
  inferred from config alone)
- `safe_mode` + reason (trust failure / crash loop / unresolved roots / audit failure / etc.)
- `overflow_dirty_roots_pending` (count/list summary) and last overflow timestamp/counter
- `deferred_scan_count` / locked-retry deferred count
- `audit_write_degraded` (true when audit append/flush failed)
- `last_error` / health counters (bounded)

Overflow, deferred scans, and safe mode must all be visible in status. Detections already recorded remain
visible even when audit append fails (read-only visibility; no new mutating action).

On unexpected pipe-server failure (existing behavior): do **not** record clean shutdown;
enter safe/stopped failure path (keeps crash-loop signal). This remains.

### 1.4 Config reload (trusted, atomic)

Trigger: authenticated admin IPC `ReloadConfig` (existing path) and/or SCM paramchange
hook (if/when wired). Reload path:
- Re-read disk config through `load_trusted_config` only (existing).
- Validate full config object.
- Classify fields:
  - reloadable: `service.watcher_enabled`, `service.process_monitor_enabled`,
    `service.process_poll_interval_ms`, `service.watcher_debounce_ms`,
    `service.watcher_queue_max_items`, `service.watcher_queue_max_bytes`,
    IPC rate/timeout/connection limits (applied to new connections; existing connections
    keep their bound deadlines), exclusions/scan roots/policy knobs that do not move
    trust boundaries.
  - restart-required (reject with clear typed error, keep old config): `data_dir`,
    pipe name/bindings, service identity/install mode.
- Apply atomically under `ConfigCell` lock (existing). On validation/trust failure keep
  old config and return/log structured error.
- Watcher/scheduler observe config generation: on reload, watcher runtime is
  stopped/restarted only if watcher-affecting fields changed; roots/denied prefixes are
  recomputed via trusted startup logic (fail closed => enter safe mode rather than run
  unguarded).

## 2. Watcher -> scheduler wiring

### 2.1 Data flow

```
ReadDirectoryChangesSource (OS events)
  -> DebouncedWatcher.push(WatchEvent{path, tick_ms})
      - denied_prefixes checked (canonicalized roots; path_is_within, no trailing-dot/space strip)
      - bounded queue (count+bytes); overflow => DirtyRoot, drop event, no silent drop
  -> DebouncedWatcher.poll(now) => ready paths
  -> ScanDispatchQueue (bounded) => worker pool
  -> open + verify + scan + audit (+ IPC event record)
```

Dirty roots from overflow are scheduled as bounded "rescan root" jobs (rate-limited),
not immediate full-volume scans. The rescan walks only the dirty root with existing
walker/scanner rules and exclusions.

**D3 condition (coverage persistence):** dirty-root state survives restart (persisted in service-owned
state under the M2-private data_dir, protected by the same trust checks) OR startup triggers a conservative
rescan for previously-dirty roots. Startup must not silently forget an overflow/dropped-coverage condition.
Persisted dirty-root records are cleared only after a successful bounded rescan completes and is audited.

### 2.2 Scan-after-close / stability

Watcher events do not imply the writer has closed. Before scanning a ready path:
1. Skip if path is denied by `path_is_within` against canonicalized denied prefixes
   (defense in depth; watcher already drops, but dispatch rechecks).
2. Open the event-derived path in **verbatim form** (`watch::to_verbatim_event_path`) or
   by file ID (Gate 2). Do not scan a path opened by a different non-verbatim alias.
3. Verify the opened handle's final path / file identity matches the event (Gate 2):
   - obtain final path via `GetFinalPathNameByHandleW` (existing win32 helpers) and/or
     file ID/volume+index; compare against the intended canonical/verbatim target.
   - if mismatch: do not scan; record `Incomplete/IdentityMismatch` audit event.
4. Acquire scan eligibility using existing scanner open/read rules (no-follow reparse by
   default, M2 identity capture). If sharing violation/lock: enqueue bounded retry with
   backoff (250ms, 1s, 2s, 5s, max total 30s, per-item retry budget). Never busy-loop.
5. Scan only after stable open/read succeeds. Use a read-only handle; pass handle/bytes to
   scanner path (Slice 2 keeps in-process scan call; Slice 3 moves to worker process).

### 2.3 Bounded queue / overflow

- `DebouncedWatcher` remains the pure queue owner (existing). Limits come from validated
  `ServiceConfig` (`watcher_queue_max_items`, `watcher_queue_max_bytes`).
- OS buffer overflow (`ReadDirectoryChangesW` overflow signal / `win32_watch` overflow)
  => `push_overflow(root)`; mark dirty root; emit audit/event counter; never silent.
- Debounce queue overflow => `push()` returns `DirtyRoot`; drop event only, mark dirty,
  record metric/audit. Never grow unbounded.
- Scan dispatch queue is also bounded (separate capacity, default derived from worker
  count * small factor, capped). Overflow => mark dirty root / reschedule, never block
  watcher thread.

### 2.4 Canonicalized exclusion-root guard (Gate 3)

- `host::watcher_denied_prefixes(&config)` computes canonicalized roots once at startup.
  It fails closed if `data_dir` cannot be canonicalized. (Existing.)
- Slice 2 wires this into the *running* watcher runtime and scan dispatcher:
  - watcher source watches configured roots but never scans denied prefixes;
  - `DebouncedWatcher` receives `denied_prefixes` from startup computation;
  - scan dispatcher rechecks denied prefixes before open/scan (defense in depth).
- Config reload recomputes roots through the same trusted logic; failure => safe mode
  (no unguarded watcher start).
- Denied roots include at minimum: `data_dir` (covers quarantine/log/db), configured log
  file/dir, service install/binary/config locations as available from trusted config.

## 3. Scan dispatch, audit, and "no auto-quarantine" policy

### 3.1 Fixed policy (hard rule)

- **NO auto-quarantine on access.** Watcher/scheduler detections never call
  `quarantine_candidate` automatically.
- Detection flow:
  1. scanner produces `FileReport` / detection result (existing engine).
  2. service allocates server-owned detection record/ID (existing model) and stores it.
  3. append audit record (`source=on_access|scheduled_scan|manual_scan`, path sanitized,
     verdict, rule IDs, identity hash, action=`none|recommended_quarantine`).
  4. surface event over IPC status/event query (server-owned IDs only).
- Quarantine remains only via explicit admin IPC `Quarantine { detection_id }`:
  `ServiceHost` resolves server-owned record and re-runs `QuarantineCandidate::try_new`
  before store action (existing). This is the M2 eligibility gate.

### 3.2 M2 eligibility gate reuse (no parallel logic)

Quarantine eligibility is only:
- `QuarantineCandidate::try_new(&record.file_report)` (existing type-enforced gate) and
- store-side M2 invariants (protected path, identity/handle recheck, re-hash by handle
  / verified identity checks as implemented by M2 store).

Slice 2 must not add a second "looks eligible" path. Any new code that needs eligibility
calls `QuarantineCandidate::try_new` or a store API that enforces it.

For on-access scan-to-detection: the report must carry the same evidence needed by M2
(hash/signature/YARA provenance as applicable). Heuristic-only / non-qualifying results
are never eligible and are never auto-quarantined.

### 3.3 Event-path identity / TOCTOU controls (Gate 2 / F6)

- Open event-derived paths in verbatim form (`\\?\`) or by file ID before scanning.
  Use `watch::to_verbatim_event_path` as the naming helper; actual open uses win32
  handle-based open with no-follow/reparse policy consistent with M2.
- Verify opened handle identity matches the event target (final path / file ID). If not
  equal, do not scan target contents under the wrong identity; record mismatch and skip.
- Config/crash-state F6 follow-up: move verify-then-read to handle-based
  open+verify+read (same handle) for trusted config/crash-state reads where practical;
  persist crash-state with fsync(temp)+rename+fsync(dir)+post-verify. This is a
  real-time-operation hardening item (Gate 4) because slice 2 makes the service run
  continuously.

## 4. SLICE-2 GATES mapping (must be concrete)

| Gate (FOLLOWUPS-M3) | Concrete test | Phase | Notes |
|---|---|---|---|
| 1. Direction (b) real-name test: create real on-disk sibling dirs named `Aegis.` and `Aegis ` (via `\\?\`) next to data dir and prove watcher deny guard does **not** exclude them. CI-only, ignored; MUST FAIL not skip when setup is denied. | `apps/aegis-service/tests/watcher_gate.rs` (new, ignored) `watcher_deny_guard_does_not_exclude_real_trailing_dot_or_space_sibling_dirs`: create temp base + `Aegis` data dir; compute `watcher_denied_prefixes`; create `\\?\...\Aegis.` and `\\?\...\Aegis ` as real dirs (fail test if setup cannot create; do not skip); push events for files under those siblings through `DebouncedWatcher` and assert `pending_len()==2` / events not denied. | Phase C (watcher wiring) / must land before watcher runtime enabled by default. | Uses `std::fs::create_dir` on verbatim path; on setup error `panic!`/assert (FAIL), not `return`/skip. |
| 2. Event-derived path identity: open event-derived paths in verbatim form (`\\?\`) or by file ID, and verify opened handle final path/file ID matches event before scanning. Add regression test with an `x.`-style name (CI-only ignored; FAIL not skip when setup is denied). | (a) Unit: `watch::tests::verbatim_event_path_converts_disk_path` exists; extend with `x.` case. (b) Integration (CI-only ignored) `event_path_identity_x_dot_name_opens_same_identity`: create real file named `x.` via `\\?\`, emit/watch event, open via verbatim path helper + handle open, compare final path/file ID; assert mismatch path would be rejected (negative test with renamed target). | Phase C/D boundary (before scan dispatch from watcher events). | Scanner/dispatch must use handle identity check; no raw-path-only scan. |
| 3. Watcher exclusion-root wiring: wire canonicalized exclusion roots into running watcher/scanner path, computed once at startup; fail closed if required root cannot be resolved (no unguarded watcher start). | (a) Unit: `host::tests::host_watcher_denied_prefixes_exclude_aliases_and_not_siblings` exists. (b) New host runtime test `service_fails_closed_when_watcher_exclusion_root_unresolved` (unit, temp paths / missing data_dir) asserts startup enters safe mode / refuses watcher start. (c) Integration test in `service_lifecycle`/host harness asserts watcher thread not started when roots unresolved. | Phase A (host orchestration) + Phase C. | Existing `watcher_denied_prefixes` already fails closed for unresolved data_dir; wiring makes runtime obey it. |
| 4. Real-time-operation follow-ups: drain decode removal; F6 verify-then-read + fsync; safe-mode read-only diagnostics (must be addressed before/with real-time wiring as applicable). | Drain decode: `ipc::server` test `post_response_does_not_decode_second_frame` (unit) + existing timeout tests still pass. F6: Windows-only ignored test `trusted_config_read_uses_same_handle_no_toctou` / `crash_state_persist_fsyncs` (fail not skip on setup denial) exercising handle-based read helper. Safe mode: pipe test `safe_mode_exposes_read_only_status_and_rejects_mutating_ops` (CI job). | Drain decode Phase B (IPC hardening) before/with slice 2; F6 Phase A; safe-mode diagnostics Phase A/B. | All three are "before/with real-time wiring" gates. |

## 5. Resource management

Budgets (from `ServiceConfig` / existing defaults; validated):
- Watcher debounce: `watcher_debounce_ms` (default 1500).
- Watcher queue: `watcher_queue_max_items` (10k), `watcher_queue_max_bytes` (16 MiB).
- Scan dispatch queue: bounded (default `2 * scan_worker_count`, cap 256 items); overflow marks dirty root + audit counter.
- Scan workers: bounded by `Config::scan_workers()` / memory budget; background priority.
- CPU: worker threads `BELOW_NORMAL` (or idle) where supported; no busy loops; sleeps/backoff on empty queues.
- I/O: sequential read via bounded scanner; no memory-mapped untrusted files; handle-based.
- Per-file scan timeout: bounded (default 30s, configurable constant/config field only if added with validation+test; otherwise constant in Slice 2 with ADR note).
- Retry budget: locked-file retries bounded (max total 30s per item, max attempts 5), then defer/drop-with-audit.
- Dirty-root rescan: rate-limited (min interval per root, default 60s) and coalesced.

Measurement plan (VM/CI runner only, not this machine):
- Idle 10 min: sample process CPU%/working set (`GetProcessTimes`/`GetProcessMemoryInfo` via perf harness) target <1% CPU avg, <80 MB working set (goal, not guarantee).
- 10k-event burst: assert bounded queue memory delta and dirty-root counter increments; no OOM.
- Quick scan warm cache: ensure worker cap/priority respected.
- Record results in `BENCHMARKS.md` when harness lands (later slice/PR).

## 6. Failure modes / fail-open vs fail-closed (explicit)

| Scenario | Decision | Rationale |
|---|---|---|
| IPC auth/DACL/token identity failure | **Fail closed** | No privileged action for unauthorized caller. |
| Config/ACL/data_dir/audit-log trust failure at startup | **Fail closed** (safe mode / refuse start) | Privileged service must not run untrusted. |
| Audit log cannot be opened/appended/flushed for a privileged action | **Fail closed for the action** | No privileged action without durable audit record path; return error. Detections already produced/stored remain visible via read-only status/query; disk-full/append-failure test required (D5). |
| Watcher exclusion root unresolved | **Fail closed** (no watcher start / safe mode) | Unguarded watcher risks self-scan loop. |
| Event path identity mismatch / cannot verify handle | **Fail closed for that scan** | Do not scan wrong file; audit `Incomplete`. |
| Scan/parser/timeout/read error | **Fail closed for verdict** (`Incomplete/Error`), **fail open for availability** | Never mark clean; never hang system. |
| Watcher/dispatch queue overflow | **Fail closed for coverage** (drop event + mark dirty + schedule rescan + audit counter), **fail open for availability** | Never silent; never OOM/block. |
| Locked file | **Fail open for availability** (bounded retry/defer), **fail closed for verdict** | No busy loop; no clean verdict. |
| Detection found on access | **No auto-quarantine** (fail closed against destructive action); audit+notify only | False-positive/TOCTOU safety (D-9). |
| Quarantine/restore/purge request | **Fail closed** (server-owned ID + revalidate M2 eligibility + store checks) | No confused deputy. |
| Service/watch loop crash | **Fail open for user file access** (user-mode cannot block), **fail loud** (event log/audit/safe mode after crash-loop threshold) | Availability; no silent protection loss. |
| Dirty-root rescan backlog too large | **Fail open for availability** (rate-limit/coalesce), **fail closed for coverage visibility** (health counter/audit) | Avoid self-DoS. |
| Audit disk growth | **Fail open for system availability** (size cap/warn + health signal), **fail closed for new privileged actions when audit cannot be written** | Never silent; operator-visible. |

## 7. Test plan

### 7.1 Unit / deterministic (CI default, no elevation)

- Debounce/coalesce/exclusion/overflow: existing `watch::debounce` tests + Gate 1 real-name
  test is **ignored CI-only** (real FS) because it needs `\\?\` sibling creation.
- Event identity: `to_verbatim_event_path` unit tests including `x.`-style name.
- Dispatch policy: on-access detection -> audit event recorded, **no** quarantine call
  (mock store asserts zero calls).
- Scheduler due/mark_ran: existing.
- Host orchestration state machine: startup fail-closed when roots unresolved/audit open
  fails; reload keeps old config on invalid/trust failure.
- IPC: post-response does not decode second frame (drain-decode removal) regression test.
- Safe-mode dispatch: mutating ops rejected; read-only status allowed (admin-only) only when auth/ACL setup
  succeeded; when auth/ACL setup fails, no IPC is opened (D4) — tested by startup/orchestration unit test.
- Status surface: overflow, deferred scans, safe mode, `realtime_protection_active=false` (owner-approved
  default `false`, opt-in/experimental; `config.rs` update lands in a separate PR) are visible in status.
- Audit failure (D5): disk-full/append-failure injection test proves privileged action is refused when audit
  cannot be appended; detections already stored remain visible via read-only status/query.

### 7.2 Integration (CI Windows job, no SCM install unless guarded)

- In-process host harness with fake event source + real temp dirs: write event -> debounce
  -> scan dispatch -> detection record + audit entry; assert no quarantine store call.
- Overflow: fake source floods -> dirty root marked + audit/metric + no panic/OOM.
- Config reload: trusted reload swaps reloadable fields; invalid reload keeps old config.

### 7.3 CI-only ignored / real Windows behavior (must FAIL, not skip, when setup denied)

Runs in the dedicated M3/Windows CI job (admin/service-capable runner context) under
`#[ignore]` with explicit reason and setup assertions that fail on permission/setup denial
(never `return`/silent skip):
- Gate 1: real `Aegis.` and `Aegis ` dirs via `\\?\` next to data dir; deny guard must
  not exclude them.
- Gate 2: real `x.`-style file identity test (create via `\\?\`, open verbatim/by file ID,
  verify same identity).
- Gate 4 / F6: handle-based verify-and-read same-handle test; crash-state fsync/replace
  test.
- Ignored 8.3/junction tests remain (existing) and must keep failing on setup denial.

### 7.4 VM/SCM/real watcher (guarded CI job, never this machine)

- Real `ReadDirectoryChangesW` over temp dir: create/modify/rename/close produces
  coalesced scan-after-close behavior.
- SCM lifecycle: start/stop/shutdown/preshutdown transitions, drain, clean crash-state
  persistence.
- Real ACL/DACL tests (existing pattern) for service pipe and private dirs.
- No service/driver/ETW/registry install/start/stop on developer machines.

## 8. Threat-model additions (for slice 2 implementation PRs)

- IPC: add/extend note for safe-mode read-only diagnostics endpoint (admin-only,
  unauthenticated callers still denied; mutating ops rejected). If auth/ACL setup failed, no IPC is
  opened at all (D4). Document drain-decode removal rationale (no second-frame decode).
- Foundation/watcher: confirm CFG-18 (overflow marks dirty + rescan, never silent) as
  implemented; add self-scan feedback-loop guard (canonicalized denied roots, fail closed).
- Quarantine/detection: reinforce Q-19 (no auto-quarantine on access) and D-9 policy in
  runtime wiring; audit+notify only.
- Parsers/IPC: F6 handle-based verify/read/fsync follow-up (residual risk reduced).
- Availability / D2 residual risk: **until Slice 3 isolation lands, a parser/scan-engine crash or
  memory-corruption panic can take down the whole service process** (availability loss). Crash-loop guard
  enters safe mode; no auto-quarantine; user file access remains unaffected (user-mode). This is an
  explicit residual risk and Slice-3 blocker.
- Updates/ops: audit-disk-growth handling (warn/cap/health signal; fail closed on audit
  write failure for privileged actions; detections remain visible read-only).

## 9. New dependencies

None required for Slice 2 design.

If implementation needs one:
- Prefer existing workspace deps / `windows-sys` features already approved.
- Any new crate requires: MIT/Apache-2.0 compatible license, MSRV 1.95 compatible,
  justification, minimal surface, `cargo-deny`/audit review, ADR entry. No GPL/AGPL.
- No async runtime (D-10). No new watcher crate unless justified against hand-rolled
  `win32_watch` (default: keep hand-rolled).

## 10. ADR list (to add when implementing)

- ADR-0xx (proposed): Slice 2 wires watcher->scheduler with scan-after-close, bounded
  overflow=>dirty-root rescan, and canonicalized denied-root guard (fail closed).
- ADR-0xx (proposed): On-access detections are audit+notify only; no auto-quarantine;
  quarantine remains explicit IPC action revalidating M2 eligibility.
- ADR-0xx (proposed): Service host owns audit/store lifecycle; startup fails closed when
  audit or trust roots unavailable; safe mode exposes read-only admin diagnostics only.
- ADR-0xx (proposed): Event-derived scans open verbatim/file-ID and verify handle
  identity before scanning (trailing-dot/space alias safety).
- ADR-0xx (proposed, if implemented): config/crash-state use handle-based
  verify+read/write+fsync to reduce F6 TOCTOU.

(IDs assigned at implementation time; keep stable once merged.)

## 11. PR breakdown (small, reviewable, disjoint file ownership)

All PRs target `main` after this design is approved. Each PR keeps real-time protection disabled until
the final wiring PR is reviewed and explicitly enabled by config/owner decision. **D10 condition:** F6 is
the first implementation PR and lands before any wiring.

**D1/default (reconciled with Section 12):** `service.watcher_enabled` defaults to `false` (opt-in,
experimental) because Slice 2 scans untrusted files in-process under `LocalSystem` without worker
isolation. Changing the default to `true` will only be reconsidered after Slice 3 (scan-worker JobObject
isolation) is reviewed. A separate tiny PR will change `ServiceConfig::default().watcher_enabled` in
`crates/aegis-common/src/config.rs` from `true` to `false`; until that lands, the code default remains
`true` but the owner-approved/slice-2 design default is `false`.

| PR | Scope | Files (exclusive ownership) | Depends on |
|---|---|---|---|
| S2-PR0 | Design doc only (this) | `docs/development/m3-slice2-design.md` | none |
| S2-PR1 (F6, FIRST) | Handle-based verify+read+fsync for config/crash-state (open+verify+read same handle; fsync temp + rename + fsync dir; fail closed). Tests incl. swap/replace between verify and read, and failure paths. No watcher/scheduler/pipe wiring. | `crates/aegis-common/src/win32.rs` (isolated F6 functions only) + `crates/aegis-common/src/lib.rs` exports as needed + `apps/aegis-service/src/host.rs` + host tests | PR0 |
| S2-PR2 | Host orchestration skeleton: real audit/store handles, startup/shutdown sequencing, safe-mode read-only IPC status (only when auth/ACL setup trusted), fail-closed audit open; status exposes overflow/deferred/safe-mode/realtime-active. | `apps/aegis-service/src/main.rs`, `apps/aegis-service/src/host.rs` (orchestration, not F6 primitives), `apps/aegis-service/src/service.rs`, `apps/aegis-service/tests/*host*` | PR1 |
| S2-PR3 | IPC hardening: remove post-response drain decode; safe-mode read-only diagnostics op; D4 rule (no IPC when auth/ACL setup failed). | `apps/aegis-service/src/ipc/{server,mod,authz,codec}.rs`, `apps/aegis-service/tests/pipe_security.rs` | PR1 |
| S2-PR4 | Watcher runtime wiring: start/stop source + debounced watcher with canonicalized denied roots; overflow dirty-root handling; dirty-root persistence/restart rescan; no scan dispatch yet. | `apps/aegis-service/src/watch/{mod,source,debounce,windows_source}.rs`, `apps/aegis-service/tests/watcher_gate.rs` | PR2 |
| S2-PR5 | Scan dispatch (in-process): scan-after-close, verbatim/file-ID identity verification, bounded retries, audit+notify, NO auto-quarantine; dirty-root rescan scheduling; disk-full/audit-fail tests. | `apps/aegis-service/src/scheduler.rs`, `apps/aegis-service/src/scan_worker.rs`, new `apps/aegis-service/src/dispatch.rs` (single owner), narrow scanner interface only if needed | PR4 |
| S2-PR6 | Threat-model/ADR/README updates for what became active (incl. D2 parser-crash-takes-down-service residual risk). | `docs/threat-model/*`, `docs/development/adr/*`, `README.md`, `REPORT-M3.md` | PR5 |

Rules: no two PRs edit the same file concurrently; shared interfaces land first; each PR has its own CI
green run read per job before review. PR1 (F6) lands before any wiring PR.

## 12. Decisions for owner approval (numbered) — APPROVED (with conditions)

All 10 approved by owner. Conditions below are binding for implementation.

1. **D1 (Watcher enable default) — APPROVED / CHANGED:** Owner-approved Slice-2 default is
   `service.watcher_enabled = false` (opt-in, documented as experimental) because Slice 2 scans untrusted
   files in-process under `SYSTEM` without worker isolation. Reconsider changing the default to `true` only
   after Slice 3 (worker isolation) is reviewed. Status must expose `watcher_enabled_config` and
   `realtime_protection_active` separately. **Note:** `crates/aegis-common/src/config.rs` currently still
   has `true` in `ServiceConfig::default()` and will be updated to `false` in a separate tiny PR; until then
   the code default and the approved design default are intentionally out of sync and must not be claimed as
   active real-time protection.
2. **D2 (Scan dispatch execution model, Slice 2) — APPROVED:** in-process scan call on bounded worker
   threads behind `ScanExecutor` trait; no JobObject yet (D-11 remains Slice 3). **Threat-model addition
   required:** until Slice 3 isolation, a parser/scan-engine crash or memory-corruption panic can take down
   the whole service process (availability loss; crash-loop safe mode applies). Record as explicit residual
   risk and Slice-3 blocker.
3. **D3 (Dirty-root rescan) — APPROVED:** bounded/rate-limited background rescan of dirty root, not
   immediate full-volume rescan. **Condition:** dirty-root state survives restart (persisted in
   service-owned state under private data_dir) OR startup triggers a conservative rescan for previously-dirty
   roots. Startup must not silently forget an overflow/dropped-coverage condition.
4. **D4 (Safe-mode IPC) — APPROVED:** expose minimal authenticated admin-only read-only status endpoint in
   safe mode; reject all mutating ops. **Condition:** if authentication or ACL setup is what failed (pipe
   DACL/identity verification cannot be trusted, or pipe cannot be created with required security), do **not**
   open IPC at all; fail closed and rely on SCM/event-log/audit-file diagnostics only.
5. **D5 (Audit on failure) — APPROVED:** audit append/flush failure => refuse the privileged/mutating action
   and mark degraded-safe (fail closed). **Condition:** on audit failure, never lose detection results: buffer
   them in a bounded buffer, retry append with backoff, keep them visible in status, and never hang. Add a
   disk-full (or append-failure) test; detections already produced/stored remain visible via read-only
   status/query even when audit append fails. No new privileged mutating action proceeds without durable audit.
6. **D6 (Process monitor in Slice 2) — APPROVED:** do not start process polling loop in Slice 2.
7. **D7 (Config reload behavior for watcher roots) — APPROVED:** recompute denied roots on reload; if
   unresolved, enter safe mode rather than continue unguarded.
8. **D8 (Locked-file retry budget) — APPROVED:** 5 attempts / 30 s max total, then an `Incomplete/Deferred`
   audit event **and mark the scope dirty for a later rescan** (no busy loop).
9. **D9 (Drain decode follow-up) — APPROVED:** remove post-response drain decode; wait for EOF/disconnect
   with bounded small read.
10. **D10 (F6 scope/order) — APPROVED:** handle-based verify+read+fsync for config/crash-state is the
    **first PR** and lands before any wiring. No watcher/scheduler/pipe wiring PR starts before F6 lands.

## 13. What can go wrong (summary)

- **Self-scan feedback loop**: watcher sees Aegis data/quarantine/log writes and rescans
  forever. Mitigation: canonicalized denied roots, fail closed when unresolved, defense in
  depth recheck in dispatcher.
- **False-positive blast radius**: wrong on-access detection. Mitigation: no auto-quarantine;
  audit+notify only; M2 eligibility gate for explicit action.
- **TOCTOU / alias confusion** (`Aegis.` / trailing dot/space / `x.`): wrong file scanned or
  wrong exclusion decision. Mitigation: Gates 1-2 tests, verbatim/file-ID open + identity
  check, no dot/space stripping in deny matching.
- **Audit disk growth**: append-only chain grows. Mitigation: size warning/health counter;
  fail closed on write failure; rotation/retention policy is a follow-up decision (not
  silent delete).
- **Event flood / queue overflow**: missed coverage or memory growth. Mitigation: bounded
  queues, drop+dirty+rescan, rate-limited rescan, metrics.
- **Shutdown hang**: worker blocked. Mitigation: bounded drain, cancellation, watchdog
  timeout -> incomplete audit record.
- **Stale config / untrusted reload**: privilege/policy confusion. Mitigation: trusted
  verifier only, atomic swap, restart-required for trust-boundary fields.

## 14. Exit criteria for Slice 2 implementation (future)

- All SLICE-2 GATES tests present and passing in CI (including ignored real-FS tests that
  FAIL on setup denial).
- CI green per job on the slice-2 final head (Lint, Build+test+--ignored, M3 service tests,
  MSRV 1.95, Fuzz smoke; plus any new guarded workflow job if added).
- Fresh independent read-only security review over unsafe/watcher/IPC/host changes with no
  anchoring.
- README updated to state real-time protection is active only for the specific wired scope
  (and still no auto-quarantine) once actually enabled.
