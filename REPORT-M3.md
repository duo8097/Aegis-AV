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
- Run 52743290518 (9096a04) ❌ Windows/M3 service (arg/guard issue). MSRV ✅ Fuzz ✅.
- Run 52744113791 (3bfb56e) ❌ M3 service lifecycle locate binary. Others ✅.
- Run 52745083730 (d7d86e7) ✅ all jobs green (see prior report; named admin-only + lifecycle ok).
- Run 52767615137 (436ea8c) ✅ all jobs green.
- Run 52771753246 (d5ac751) ❌ Build and test + M3 service tests failed on `real_pipe_rejects_unauthorized_and_accepts_admin` (OS 1309 impersonation bug).
- Run 52778842379 (5a426b2) ✅ Build and test (Windows, MSVC) ✅ (7m29s). M3 service tests (Windows) ✅ (1m12s) — 48 passed; `real_pipe_rejects_unauthorized_and_accepts_admin ... ok`; `service_lifecycle_install_start_stop_delete ... ok` (guarded). MSRV (1.95) ✅. Fuzz smoke (Ubuntu, nightly) ✅. **Does NOT include (a)(b)(c) gate tests added after this run.**
- Run 52863062347 (8b8462f) **cancelled/stuck** at 41m: `M3 service tests (Windows)` hung in `Run ignored aegis-service tests (safe)` (flood test unblock insufficient; worker loops back to ConnectNamedPipe). Root cause fixed in `fbd2055`.
- Run 52870977092 (e7f8688) **cancelled/stuck** at ~20m: same job hung (DACL test deadlock: server `ConnectNamedPipe` waited forever because DACL-denied client never connected). Root cause fixed in `93cd438` (no server connect needed; DACL enforced at open).
- Run 52874254995 (b2289b0) ❌: MSRV ✅ (2m47s). Fuzz smoke (Ubuntu, nightly) ✅ (7m47s). M3 service tests (Windows) ❌ (1m13s) — `real_pipe_dacl_denies_non_admin_token ... ok`, `real_pipe_rejects_unauthorized_and_accepts_admin ... ok`, `real_pipe_stalled_client_times_out_no_lingering_reader ... ok`, but `real_pipe_bounded_concurrent_connections_and_flood ... FAILED` (0 successful bounded connections; race/startup flake). Build and test (Windows, MSVC) ❌ (4m26s) on ignored filesystem tests.
- Fix `b809076`: add server startup wait + connect retries in flood test.
- Run 52875876869 (c3362b4) ❌: MSRV ✅ (2m50s). Fuzz smoke (Ubuntu, nightly) ✅ (9m41s). M3 service tests (Windows) ❌ (1m13s) — `real_pipe_dacl_denies_non_admin_token ... ok`, `real_pipe_rejects_unauthorized_and_accepts_admin ... ok`, `real_pipe_stalled_client_times_out_no_lingering_reader ... ok`, but `real_pipe_bounded_concurrent_connections_and_flood ... FAILED` (0 successful bounded connections). Build and test (Windows, MSVC) ❌ (3m57s) — failing step: **Run ignored filesystem tests** (`cargo test --workspace --locked --no-fail-fast -- --ignored --skip service_lifecycle`); failing test: `aegis-service --test pipe_security real_pipe_bounded_concurrent_connections_and_flood` (same root-cause symptom: 0 successful bounded connections). Named from log.
- Run 52904536040 (b99ee1f) ❌: MSRV ✅ (2m37s). Fuzz smoke (Ubuntu, nightly) ✅ (9m51s). M3 service tests (Windows) ❌ (1m0s) — `real_pipe_dacl_denies_non_admin_token ... ok`, `real_pipe_rejects_unauthorized_and_accepts_admin ... ok` (real-pipe admin/ACL test named), `real_pipe_stalled_client_times_out_no_lingering_reader ... ok` (a: proves stalled connect/sends-nothing/half-frame cannot hold a worker; uses read-thread + hard deadline + `CancelIoEx` + disconnect + join), but `real_pipe_bounded_concurrent_connections_and_flood ... FAILED` (panic: "server instances did not become ready; ready=1" — only 1/2 pipe instances created; second create failed silently in worker) and `real_pipe_squatted_name_refused_at_startup ... FAILED` (wrong test assumption: squatter used `max_instances=1` + `first_instance=true`, server tried `max_instances=2` => got ERROR_PIPE_BUSY 231, not refusal). Build and test (Windows, MSVC) ❌ (3m37s) — failing step **Run ignored filesystem tests**; same two failing tests: `real_pipe_squatted_name_refused_at_startup` (os error 231) and `real_pipe_bounded_concurrent_connections_and_flood` (ready=1). `service_lifecycle_install_start_stop_delete` not reached (blocked by earlier ignored-test failure in Windows job ordering) / not named as passing in this run.
- Run 52906699105 (f74c368) ❌: MSRV ✅ (2m6s). Fuzz smoke (Ubuntu, nightly) ✅ (7m47s). M3 service tests (Windows) ❌ (1m12s) — `real_pipe_squatted_name_refused_at_startup ... ok`, `real_pipe_dacl_denies_non_admin_token ... ok`, `real_pipe_rejects_unauthorized_and_accepts_admin ... ok`, `real_pipe_stalled_client_times_out_no_lingering_reader ... ok`, but `real_pipe_bounded_concurrent_connections_and_flood ... FAILED` with surfaced root cause: `create pipe instance failed (index=1 first=false max_instances=2 os_error=0): pipe name already exists; ready=1`. Build and test (Windows, MSVC) ❌ (3m16s) on **Run ignored filesystem tests** (same failing test: `real_pipe_bounded_concurrent_connections_and_flood`).
- Root cause (b, real bug): `create_pipe_server_instance` treated `GetLastError()==ERROR_ALREADY_EXISTS` as refusal even when `CreateNamedPipeW` returned a valid handle for a non-first instance. For additional instances of our own pipe, ERROR_ALREADY_EXISTS is expected (name exists by design). Fix `9ca9734`: only refuse on ERROR_ALREADY_EXISTS when `first_instance==true` (anti-squatting path); non-first valid-handle instances are accepted. First instance still carries `FILE_FLAG_FIRST_PIPE_INSTANCE`; all instances keep same explicit DACL + `PIPE_REJECT_REMOTE_CLIENTS`. Instrumentation kept (os_error/index/first/max_instances). (b) was not a flake.
- Run 52908080646 (b4e30ee) ❌: MSRV ✅ (2m58s). Fuzz smoke (Ubuntu, nightly) ✅ (9m43s). M3 service tests (Windows) ❌ (1m15s) — `real_pipe_squatted_name_refused_at_startup ... ok`, `real_pipe_dacl_denies_non_admin_token ... ok`, `real_pipe_rejects_unauthorized_and_accepts_admin ... ok`, `real_pipe_stalled_client_times_out_no_lingering_reader ... ok`, but `real_pipe_bounded_concurrent_connections_and_flood ... FAILED` (`expected at least some successful bounded connections, got 0; sample errors: []`). Build and test (Windows, MSVC) ❌ (4m26s) on **Run ignored filesystem tests** (same failing test). `service_lifecycle_install_start_stop_delete` not reached. New failure mode after root-cause fix: clients connect but no success counted and no open errors recorded (likely server returned non-ok/error response or read/write failure; test now records read/write/body errors for next run).

## Missing / exact remaining steps (do in order)
1. **Finish step 1 gate (BLOCKER for step 2+):** confirm CI run 52874254995 (or latest head) is green and name from logs: `real_pipe_stalled_client_times_out_no_lingering_reader`, `real_pipe_bounded_concurrent_connections_and_flood`, `real_pipe_dacl_denies_non_admin_token`, `service_lifecycle_install_start_stop_delete`. If any fails, fix root cause (no weaken). Remote-client infeasibility remains documented in threat model (not tested).
2. **Step 2 (complete):** wire real SCM host loop: on SCM start load config via `load_trusted_config` + load/persist crash state via `load_persisted_crash_state`/`persist_crash_state` in M2-private `data_dir`; refuse/tamper => fail safe (safe mode). Start pipe server/scheduler/watchers only when not safe-mode; on stop signal stop watchers/scheduler/pipe, flush audit, set STOPPED. Make service_main run this host loop (not just block). Config reload trigger (control/IPC admin) reads disk through trusted verifier and swaps atomically. Ensure restricted service DACL is set by installer/CI (test extended; add SCM-start path test only in CI). Keep no install/start/stop on dev machine.
3. **Step 3 (complete):** wire `ReadDirectoryChangesSource`/`DirWatcher` into service host loop with debounce (`DebouncedWatcher`), overflow => `push_overflow`/dirty-root rescan (never silent), self-path guard for data_dir/quarantine/audit/log, no feedback loop. Wire scheduler + process monitor + scan dispatch (no auto-quarantine on access). Add Windows-only ignored integration test for real ReadDirectoryChangesW create/modify event; add fake-source end-to-end unit test (event -> debounce -> scan dispatch record, no quarantine side effect).
4. **Step 4:** implement scan-worker restricted-token process with Job Object limits (memory/CPU/time/kill-on-close, no network where feasible) in win32 module (unsafe/SAFETY). Pass read-only handle in / verdict out over pipe/frame protocol; supervisor restarts on crash; fallback to in-process scan only behind explicit debug/test flag (default off). CI-only Windows test with throwaway process/job.
5. **Step 5:** integration tests (CI-only for SCM/real ACL pipes): end-to-end harness (fake event source + real scanner over temp dirs) asserts file write -> debounce -> scan -> detection record/audit, no quarantine side effect; IPC loopback over test pipe name verifies authz/ID-only rule and non-admin denial.
6. **Step 6 (LAST, do not skip):** independent read-only adversarial review in a FRESH session covering pipe auth bypass, forged requests, ID/path confusion, valid-ID-but-modified-file, queue exhaustion, feedback loops, TOCTOU, privilege misuse, and EVERY unsafe block (update `docs/development/unsafe-inventory.md` with file:line/reason/SAFETY for any new block). Fix real findings with regression tests that fail without fix; final re-review. If not finished, say so plainly and DO NOT describe M3 as complete/ready to merge.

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

## Merge recommendation
**Do not merge. PR #5 remains draft/WIP. M3 is NOT complete and NOT ready to merge.**
- Step 1 gate (a/b/c + lifecycle) not yet proven by green CI log naming the required tests (latest run 52874254995 pending at report time).
- Step 2/3/4/5 incomplete (SCM host loop not fully wired, watcher not fully wired to scheduler/dispatch, no JobObject scan-worker runtime, no full integration harness).
- Step 6 adversarial fresh-session review NOT performed. No claim of completion/readiness is made.
