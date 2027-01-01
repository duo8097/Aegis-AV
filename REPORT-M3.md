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
- Step 1 gate tests not yet CI-green on this commit.
- Remote-client rejection not directly integration-tested (flag set; residual risk documented).
- Synchronous-read + CancelIoEx approach relies on CancelIoEx canceling pending ReadFile on same handle; CI test (a) will confirm no hang/linger.
- SCM service host skeletal; no service install/start/stop performed on this machine.
- No real ReadDirectoryChangesW backend / no real scan-worker JobObject process yet.
- No end-to-end integration harness / no adversarial review pass yet.

## Decisions made
- D-1 LocalSystem + compensating controls (M3).
- D-2 admin-only IPC. D-4 no auto-quarantine on access. D-8 polling process monitor.
- Mutating IPC ops require server-issued opaque IDs only; server revalidates with `QuarantineCandidate::try_new` on own record.
- Deadline enforcement: CancelIoEx+disconnect+reader-thread-join (not full OVERLAPPED) — reason documented.
- No service/driver/ETW/registry/Defender changes on dev machine; lifecycle tests CI-only guarded.

## Proposed workflow change (NOT applied; WORKFLOW_CHANGE_APPROVED: NO)
- Add a fast `lint` job (cargo fmt --check + clippy --workspace --all-targets -D warnings) that heavy jobs depend on via `needs:` so lint errors fail in ~1 minute.
- Add a `workflow_dispatch` job that runs only `aegis-service --test pipe_security`.
- Keep every existing check; no removals/weakening. Pin any new third-party action by full commit SHA.
(Not implemented in workflow files.)

## Merge recommendation
**Do not merge. PR #5 remains draft/WIP. M3 is NOT complete and NOT ready to merge.**
- Step 1 gate (a/b/c + lifecycle) not yet proven by green CI log naming the required tests (latest run 52874254995 pending at report time).
- Step 2/3/4/5 incomplete (SCM host loop not fully wired, watcher not fully wired to scheduler/dispatch, no JobObject scan-worker runtime, no full integration harness).
- Step 6 adversarial fresh-session review NOT performed. No claim of completion/readiness is made.
