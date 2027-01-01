# REPORT-M3

## Scope / status
- **PART A completed.** `origin/m2` (`85b532f`) merged into `origin/main` (`fa47b3d`). Deleted local+remote `m2` after green main CI 52733452053.
- Branch `m3` from `origin/main`; PR **#5** open/draft (never merged), base `main`.
- **M3 step 1 is NOT marked done.** Step 1 security-gap tests (a/b/c requested) are implemented in code but CI-green evidence for this exact commit is pending. Do not move past step 2 until CI passes and names these tests.

## What is done (landed on m3)
- Phase 0 scaffold (`9096a04`), CI fixes (`3bfb56e`,`d7d86e7`), Step 1 partial (`6a3bcdf`), Step 2 partial (`436ea8c`), step 1a hardening (`320c254`), pipe identity fix + simplified smoke test (`5a426b2`), step 1 gate tests (a/b/c) (`b88d631`, CI pending).
- Step 2 partial hardening (`a78053c`): persistent crash-loop counter load/persist with M2-private data_dir trust verification (fail closed on tamper/untrusted); trusted config loader requires absolute path, verified private data_dir + verified private config path, canonical containment under data_dir, config.data_dir match. SCM stop-pending/stopped transitions and stop signaling in win32_service skeleton. Tamper-refusal tests added (`#[ignore]`, require admin/private-dir CI setup) + pure round-trip test.
- Step 3 partial (`1e008c8`, local unpushed): real `ReadDirectoryChangesW` backend in `crates/aegis-common/src/win32_watch.rs` (ADR-016 unsafe module) with overlapped read + timeout + CancelIoEx drain; Windows source adapter; `DebouncedWatcher::push_overflow` for OS overflow (no silent drops). Not fully wired into service host loop/scheduler yet.
- Local working-tree edit pending: lifecycle test extended with restrictive service DACL `sdset/sdshow` assertion (CI-only).
- IPC: server-issued opaque IDs only for mutating ops; server revalidates with `QuarantineCandidate::try_new`. DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, `FILE_FLAG_FIRST_PIPE_INSTANCE` on first instance, `PIPE_REJECT_REMOTE_CLIENTS`, client token identity (ImpersonateNamedPipeClient+OpenThreadToken+RevertToSelf), frame cap, per-connection deadline/rate-limit/request-id monotonic+replay dedupe.
- Read timeout: synchronous ReadFile in helper thread with deadline; on timeout `CancelIoEx` + disconnect + reader-thread join (no lingering reader thread). Chosen over full OVERLAPPED I/O for single-request-per-connection simplicity while preserving hard deadline and guaranteed join. (See threat model note.)

## Step 1 gate tests (must be named in CI log for the passing commit)
- (a) `real_pipe_stalled_client_times_out_no_lingering_reader` — connects+sends nothing and half-frame; asserts timeout and no lingering reader (CancelIoEx+disconnect+join). **Implemented, CI rerun 52786199707 for b88d631 was in progress; evidence pending (must be named in passing log).**
- (b) `real_pipe_bounded_concurrent_connections_and_flood` — max_instances>1 concurrent workers + flood; asserts bounded successful handling. **Implemented, CI evidence pending.**
- (c) `real_pipe_dacl_denies_non_admin_token` — real restricted non-admin token connect denied by DACL (Access Denied). **Implemented, CI evidence pending.** Remote-client: **NOT directly testable** on a single GitHub-hosted Windows runner (no second machine/SMB path). `PIPE_REJECT_REMOTE_CLIENTS` is set; residual risk documented in `docs/threat-model/ipc.md` (not claimed as tested).

## Real local command output (latest local, fbd2055)
- `cargo fmt --all -- --check` => exit 0 (FMT:0)
- `cargo clippy -p aegis-service -p aegis-common --all-targets -- -D warnings` => exit 0 (CLIPPY:0)
- `cargo clippy --workspace --all-targets -- -D warnings` => exit 0 (CLIPPY:0) (earlier checkpoint)
- `cargo test --workspace` => exit 0 (TEST:0)

## CI (PR #5) — per job
- **Run 52916004232 (c9cce23, m3) ✅ GREEN — Step 1 gate satisfied.**
  - Build and test (Windows, MSVC) ✅ (8m26s)
  - M3 service tests (Windows) ✅ (1m7s) — named: `real_pipe_squatted_name_refused_at_startup ... ok`; `real_pipe_dacl_denies_non_admin_token ... ok` (c, non-admin denied by pipe DACL); `real_pipe_rejects_unauthorized_and_accepts_admin ... ok` (real-pipe admin); `real_pipe_stalled_client_times_out_no_lingering_reader ... ok` (a, connect+sends-nothing/half-frame; hard deadline + CancelIoEx + disconnect + reader-thread join; no lingering reader); `real_pipe_bounded_concurrent_connections_and_flood ... ok` (b, max_instances=2, clients use WaitNamedPipe on ERROR_PIPE_BUSY + retry; server pre-creates instances and surfaces os_error); `service_lifecycle_install_start_stop_delete ... ok` (guarded SCM lifecycle, AEGIS_ALLOW_SERVICE_LIFECYCLE_TEST=1).
  - Fuzz smoke (Ubuntu, nightly) ✅ (8m10s)
  - MSRV (Rust 1.95) ✅ (2m56s)
- Prior failures (real bugs, fixed, no weakened assertions): 52875876869/52904536040/52906699105/52908080646/52909624566/52911220491/52912928009/52914452860. Root causes: ERROR_ALREADY_EXISTS mishandled for non-first valid instance (`9ca9734`); impersonation before read os=1368 (`4103eee`); disconnect before client drained response os=233 (`3c56d6b`); readiness/race observability (`9ec1940`/`253f29e`); squatter test assumption (`253f29e`); service-lifecycle DACL-vs-SACL assertion false positive (`c9cce23`).
- Remote-client (c): not feasible on CI runner (no remote named-pipe client context; unsafe/fake to simulate). Residual risk documented in `docs/threat-model/ipc.md`; **not implied tested**.

## Missing / exact remaining steps (do in order)
1. **Step 1 gate — DONE (CI 52916004232 green).** Do not regress; keep all named tests passing.
2. **Step 2 (complete, NEXT):** wire real SCM host loop in `apps/aegis-service/src/bin/aegis-service.rs` / `host.rs` / `win32_service.rs`.
   - On SCM start: load config via `host::load_trusted_config` and load crash state via `load_persisted_crash_state` into M2-private `data_dir`; persist crash state (`persist_crash_state`) at startup/shutdown/crash transitions. Refuse/tamper => fail safe (safe mode, no scan/watch/pipe serving except maybe minimal status if safe) per host policy.
   - Start components only when not safe-mode: pipe server (`run_named_pipe_server_concurrent`), scheduler/watchers (step 3), audit writer; on SCM stop signal: stop watchers/scheduler/pipe (set stop flag), flush audit, report STOPPED. `service_main` must run this host loop (not just block).
   - Config reload trigger (admin IPC/control) must read disk through trusted-source verifiers and swap atomically (`reload_config_from_disk` path) — no in-memory untrusted replacement.
   - Ensure restricted service DACL is set by installer path; extend CI lifecycle test to assert DACL on real SCM service (already partially asserted) and exercise start/stop transitions (guarded, `AEGIS_ALLOW_SERVICE_LIFECYCLE_TEST=1` only).
   - No install/start/stop on this dev machine.
3. **Step 3:** wire `win32_watch` ReadDirectoryChangesW backend into `watch/` + debounce/scheduler.
   - Overflow => drop events + mark dirty + rescan (no silent drops) via `push_overflow`.
   - Self-path guard/no feedback loop; never watch `data_dir` or quarantine.
   - Scan dispatch must not auto-quarantine on access (D-4); detections to audit chain only.
4. **Step 4:** implement restricted-token scan worker + Job Object limits + handle-based path passing (no raw paths from untrusted source without verification); supervisor respawn/backoff; CI-only tests proving no auto-quarantine on access and worker confinement.
5. **Step 5:** EICAR integration harness on private temp dirs with explicit assertions (detect -> audit record; no auto-quarantine unless explicit command; quarantine/restore/purge only via explicit server-side ID path). Clean up temp files.
6. **Step 6 (LAST, cannot skip):** fresh-session independent adversarial review over ALL unsafe blocks (`crates/aegis-common/src/win32.rs`, `win32_pipe.rs`, `win32_service.rs`, `win32_watch.rs`, and any other unsafe). Fix real findings with regression tests; re-review until clean. Record findings/fixes in this report.
7. Update this report after each step; run fmt/clippy/test and CI green before claiming completion. Do not merge / do not un-draft / no main.

Do not push to main. Do not merge. Remaining steps above are the exact continuation plan.

## Before-step-2 verifications (required)
1. **Impersonation (done):** `ipc/server.rs` reads frame first (`read_frame_with_timeout`) then calls `pipe_client_identity` then dispatches; no FS/quarantine action occurs in impersonated scope. `win32_pipe::pipe_client_identity` uses RAII `RevertImpersonationGuard` (Drop => `RevertToSelf`) so revert happens on success/error/panic/early return. Local tests pass: `win32_pipe::impersonation_guard_tests::{revert_guard_reverts_on_normal_drop,revert_guard_reverts_on_panic,revert_guard_reverts_on_early_return,revert_guard_reverts_on_error_path}` (assert no impersonation token remains = reverted to self/process token). CI 53081888310 (5db32d0): M3 service tests job GREEN (named gate tests + DACL negative tests all ok) but Build/test (Windows, MSVC) failed at `cargo fmt -- --check` before workspace tests ran (impersonation guard tests not executed on that run). Fmt fixed in 1300a15; CI 53083904894 pending.
2. **Lifecycle DACL assertion (c9cce23) proof (done):** before=`assert!(!sdout.contains(";;;WD")...)` (whole SDDL) after=check DACL only (`sdout.split("S:").next()...`). Reason: CI 52914452860 sdshow returned `D:(...BA)(...SY)S:(AU;FA;...;;;WD)` where WD was in SACL audit ACE, not DACL grant (false positive). Not weaker: DACL still rejects WD/BU/AU. Negative tests added and passed on CI 53081888310 M3 service tests job: `dacl_check_rejects_wd_bu_au_grants`, `dacl_check_ignores_sacl_and_accepts_restricted_dacl` (SACL-only WD/BU/AU accepted), `dacl_check_rejects_when_dacl_has_wd_even_if_sacl_also_present`.

## Unsafe inventory
- `docs/development/unsafe-inventory.md` (M3 additions + win32.rs lines). No unsafe outside ADR-016 allowlisted win32 modules.

## Unverified / risks
- CI 53086050744 (7d03937, structural DACL check + hook + report) is the latest run; confirm green and name new DACL tests from logs before further feature work.
- Remote-client rejection not directly integration-tested (PIPE_REJECT_REMOTE_CLIENTS set; residual risk documented in `docs/threat-model/ipc.md`; not implied tested).
- SCM service host is partially wired (trusted config+crash-state load/persist, safe-mode gate, stop bridge, IPC server, reload hook). Missing: real QuarantineStore wiring, audit writer, watcher/scheduler runtime wiring, flush-on-stop for all components.
- No ReadDirectoryChangesW wired to scheduler/dispatch in host (step 3 not complete). No JobObject scan-worker runtime (step 4). No EICAR integration harness (step 5).
- Step 6 adversarial fresh-session review launched (subagent ses_d30921f5bffe6RSUMt30SMQ4LS) over current pushed state; findings/fixes/re-review not complete.
- Tampered crash-state/config tests exist (`host.rs`, ignored) but are not named in CI workflow (workflow change not approved).

## Decisions made (this session)
- Used GitHub Actions CI for verification; no local clippy/tests/builds (only `cargo fmt --all`).
- WORKFLOW_CHANGE_APPROVED=NO respected: no workflow edits; proposed lint-needs gate + workflow_dispatch pipe_security job in this report only.
- Replaced SDDL string-split DACL check with structural SD/DACL/ACE SID comparison (`win32_service::windows::sddl_dacl_has_unprivileged_allow_ace`): converts SDDL->SD, reads DACL, iterates ACEs, compares SIDs via EqualSid for Everyone/BU Users/Authenticated Users; null/empty DACL refused. Added raw-SID and null/empty DACL negative tests.
- Impersonation uses RAII `RevertImpersonationGuard` (Drop RevertToSelf) so revert occurs on all exit paths; no FS/quarantine action inside impersonated scope.
- Added `.githooks/pre-commit` running `cargo fmt --all -- --check` (local hook path configured).

## CI (latest, per job)
- **53084190558 (7647c93) GREEN (baseline confirmed):** Build and test (Windows, MSVC) ✅; M3 service tests (Windows) ✅; Fuzz smoke (Ubuntu, nightly) ✅; MSRV (Rust 1.95) ✅. Named log tests: `real_pipe_stalled_client_times_out_no_lingering_reader ... ok` (a), `real_pipe_bounded_concurrent_connections_and_flood ... ok` (b), `real_pipe_dacl_denies_non_admin_token ... ok` (c), `real_pipe_rejects_unauthorized_and_accepts_admin ... ok`, `real_pipe_squatted_name_refused_at_startup ... ok`, `win32_pipe::impersonation_guard_tests::{revert_guard_reverts_on_normal_drop,revert_guard_reverts_on_panic,revert_guard_reverts_on_early_return,revert_guard_reverts_on_error_path} ... ok`, `dacl_check_rejects_wd_bu_au_grants/ignores_sacl_and_accepts_restricted_dacl/rejects_when_dacl_has_wd_even_if_sacl_also_present ... ok`, `service_lifecycle_install_start_stop_delete ... ok`.
- **53086050744 (7d03937) cancelled/superseded.**
- **53086498201 (72e9e03) FAILED:** Build and test (Windows, MSVC) ❌; M3 service tests (Windows) ❌; Fuzz smoke (Ubuntu, nightly) ✅; MSRV (Rust 1.95) ❌. Root cause: compile errors in structural DACL checker (`ACCESS_ALLOWED_ACE_TYPE` unresolved import; `GetSecurityDescriptorDacl`/`EqualSid` pointer type mismatch) plus F1 scope bug (checker nested inside `run_service_dispatcher`). Fixed in e6a9b5e/e51379f.
- **53087869261 (e6a9b5e) in progress at check time** but expected compile-fail (same import/type root cause; fix landed in 37180d6).
- **53088094074 (e51379f) FAILED:** Build and test (Windows, MSVC) ❌; M3 service tests (Windows) ❌; Fuzz smoke (Ubuntu, nightly) ✅; MSRV (Rust 1.95) ❌. Root cause: unused `FILE_NOTIFY_INFORMATION` import in `win32_watch.rs` and `EqualSid` arg pointer mutability mismatch (`*const c_void` vs expected `*mut c_void`). Fixed in 37180d6.
- **New DACL tests (raw SID / null-empty DACL / callback ACE):** present in code (`dacl_check_rejects_raw_sid_unprivileged_grants`, `dacl_check_refuses_null_and_empty_dacl`, `dacl_check_rejects_callback_allow_ace_unprivileged_grants`) but **not yet named in a green CI log** because 53086498201/53088094074 failed before tests. Must be confirmed in the next green run.

## Workflow change (approved/applied)
- WORKFLOW_CHANGE_APPROVED=YES applied: added `lint` job (fmt + clippy) and `needs: [lint]` for heavy jobs; added `workflow_dispatch` + manual `pipe-security-dispatch` job running `cargo test -p aegis-service --test pipe_security --locked`. Existing checks kept; no new third-party actions added.

## Slice proposal (mergeable slices)
- **Slice 1 (target now): IPC + service host skeleton + watcher backend, reviewed and green, with docs stating real-time protection is NOT active yet.** Includes: bounded admin-only pipe IPC (codec/authz/server/dispatcher), safe-mode/crash-loop/trusted-config-reload skeleton, win32 watcher backend module, structural DACL check/tests, impersonation RAII, CI gates. Must be security-clean/green before merge consideration.
- **Slice 2:** watcher/scheduler/component orchestration (wire ReadDirectoryChangesW to scheduler, audit writer, real QuarantineStore wiring, flush-on-stop completeness), no auto-quarantine on access.
- **Slice 3 (M3.1):** restricted-token scan worker + JobObject limits + supervisor + EICAR integration harness.

## Slice 1 status / remaining for slice 1
- Done: IPC gate tests (a/b/c/admin/squatter) previously green (53084190558); impersonation RAII + tests; structural DACL checker + negative tests (raw SID/null/empty/callback ACE); crash-loop/trusted config load/persist with M2-private verifiers; safe mode on trust/crash-loop failure; config reload via trusted verifier + atomic swap; SCM stop bridge; watcher backend (`win32_watch`) exists; README states real-time protection NOT active.
- Missing/unverified for slice 1 cleanliness: next CI run green with new DACL tests named; final fresh-session adversarial re-review + fixes; F6 handle-based follow-up not implemented (documented residual risk); workflow lint/dispatch CI behavior not yet observed on a green run; full 5a orchestration (real QuarantineStore/audit/watcher/scheduler wiring, flush-on-stop for all components) is partially incomplete (acceptable only if slice 1 remains explicitly “skeleton/not active”; still needs honest docs).
- Not in slice 1: scan-worker JobObject runtime (slice 3), EICAR harness (slice 3), full real-time orchestration (slice 2).

## Decisions made (without user)
- Used CI for heavy checks; ran only `cargo fmt --all` and low-priority `cargo check -p aegis-common -j 1` / `cargo check -p aegis-service -j 1` (BELOW_NORMAL) locally before pushes.
- Applied WORKFLOW_CHANGE_APPROVED=YES (lint gate + workflow_dispatch pipe_security job) without weakening existing checks.
- Kept F3 as deliberate residual risk (disconnect-unblock) and documented evidence/follow-up; did not switch to overlapped I/O in this slice.
- Kept F6 as documented follow-up (handle-based verify/read) to avoid risky rushed refactor.
- Did not run final review myself; wrote `docs/development/m3-final-review-prompt.md` for a fresh read-only reviewer.

## Residual risks / unverified
- F3 (deliberate): timeout guarantee depends on DisconnectNamedPipe unblocking synchronous ReadFile; CancelIoEx is best-effort. Evidence: test (a) `real_pipe_stalled_client_times_out_no_lingering_reader` passed in 53084190558; join-before-reuse in code. Follow-up: overlapped I/O / thread-targeted cancellation.
- F6 (follow-up): path-based verify-then-read TOCTOU in config/crash-state (`host.rs`). Follow-up: handle-based open+verify+read.
- New DACL tests not yet seen green in CI logs (compile failures blocked runs). 
- 37180d6 CI not yet confirmed green.
- Step 6 final clean re-review not done.
- Real-time protection NOT active; service host is skeleton.

## Merge recommendation (slice 1)
**Do not merge yet.** Slice 1 is close in scope (IPC + host skeleton + watcher backend + docs stating not active) but not mergeable until: (1) CI is green on 37180d6+ with the new DACL tests named in logs, (2) a fresh-session adversarial review (use `docs/development/m3-final-review-prompt.md`) is completed and any real findings are fixed with regression tests, and (3) report is updated with that green CI/review evidence. **M3 is not complete.**
