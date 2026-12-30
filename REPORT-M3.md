# REPORT-M3

## Scope / status
- **PART A completed.** `origin/m2` (`85b532f`) merged into `origin/main` (`fa47b3d`) (merge-base ancestor confirmed). main CI 52733452053 green (Windows ✅, MSRV 1.95 ✅, Fuzz smoke Ubuntu nightly ✅; ignored 24 passed/0 failed; named admin-only tests all ok). Deleted local+remote `m2` after green; kept `build-opt`/`m3-design`/tags/issues.
- Branch `m3` from `origin/main`; m3-design docs cherry-picked (incl. server-side-ID IPC rule). PR **#5** open/draft (never merged), base `main`.

## What is done (landed on m3)
- Phase 0 scaffold (`9096a04`): service config (validated), IPC codec/authz/dispatcher enforcing server-issued IDs only for quarantine/restore/purge and server-side `QuarantineCandidate::try_new` revalidation (no client report/path), watcher debounce/coalesce/dirty-root overflow + self-path guard (pure), polling process monitor (trait), scheduler, resource budget, scan-worker protocol/interface, fuzz targets (`ipc_message`, `scan_worker_message`), CI m3-service-tests + guarded lifecycle step, threat model/ADR updates.
- CI fix (`3bfb56e`): skip guarded `service_lifecycle` from general ignored runs; fixed libtest arg position.
- CI fix (`d7d86e7`): service lifecycle test locates built binary via `CARGO_BIN_EXE_aegis-service` / fallback; build bin before guarded step.
- Step 1 (`6a3bcdf`): named-pipe server security path — `aegis-common/src/win32_pipe.rs` (unsafe, ADR-016 extension, cfg(windows)): `FILE_FLAG_FIRST_PIPE_INSTANCE` + `PIPE_REJECT_REMOTE_CLIENTS` + restrictive SDDL DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` (SYSTEM+Builtin Administrators only), client token/SID identity check (`GetNamedPipeClientProcessId` + token membership), no impersonation, frame size cap. Server loop wired to dispatcher/authz; malformed/oversized/unauthorized refused; fail-closed on identity/read errors. Tests: unauthorized caller refused, forged report/path refused, oversized/malformed refused, valid server-issued ID acts only if server record re-validates (existing), valid ID but modified-file/store-recheck refused (new regression).
- Step 1a hardening (`320c254`): per-connection request-id monotonic/replay dedupe + rate limiting + connection deadline; timed read with disconnect-unblock on timeout (best-effort bounded wait; stalled client cannot hold server loop forever); CI-only ignored real-pipe test (`pipe_security.rs`) for admin connect/identity/frame round-trip. Added `docs/development/unsafe-inventory.md`.
- Step 2 (`436ea8c`, partial): pure host control/state (`host.rs`) with crash-loop safe-mode policy/state, atomic config cell, clean-shutdown control state; minimal Windows SCM dispatcher/control-handler skeleton (`win32_service.rs`, unsafe ADR-016 extension); console runner wiring. No service install/start/stop performed.

## Real local command output (latest, after 320c254)
- `cargo fmt --all -- --check` => exit 0 (FMT:0)
- `cargo clippy --workspace --all-targets -- -D warnings` => exit 0 (CLIPPY:0)
- `cargo test --workspace` => exit 0 (TEST:0)
- Prior evidence: step 1 `cargo test -p aegis-service` 41 passed; step 2 host tests 4 passed.

## CI (PR #5) — per job (named from log)
- Run 52743290518 (9096a04) ❌: Windows Build and test ❌ (ignored step picked up guarded lifecycle test; guard panicked as designed). M3 service tests ❌ (libtest arg position). MSRV 1.95 ✅. Fuzz smoke (Ubuntu, nightly) ✅.
- Run 52744113791 (3bfb56e) ❌: Windows Build and test ✅. MSRV 1.95 ✅. Fuzz smoke ✅. M3 service tests ❌ (lifecycle test could not locate built aegis-service.exe).
- Run 52745083730 (d7d86e7) ✅: Build and test (Windows, MSVC) ✅ (3m26s, ignored 24 passed/0 failed; named admin-only: `tests::privileged_runs_accept_detection_sources_in_a_protected_location`, `tests::provisioning_clears_explicit_and_inherited_aces`, `tests::provisioning_repairs_a_permissive_existing_child`, `tests::audit_verify_refuses_a_user_owned_audit_directory`, `tests::scan_cache_refuses_a_user_owned_database`, `win32::tests::private_administrator_directory_is_accepted`, `win32::tests::a_private_dacl_on_a_file_stays_reopenable_and_exact`, `win32::tests::administrator_account_ace_is_rejected_on_purpose`, `win32::tests::final_dacl_is_exactly_system_and_administrators_and_every_step_stays_reopenable`, `win32::tests::read_only_ace_on_a_private_directory_is_rejected`). M3 service tests (Windows) ✅ (2m0s, 37 unit passed; guarded `service_lifecycle_install_start_stop_delete ... ok`). MSRV (Rust 1.95) ✅ (1m23s). Fuzz smoke (Ubuntu, nightly) ✅ (2m42s).
- Run 52767615137 (436ea8c) ✅: Build and test (Windows, MSVC) ✅ (7m35s). M3 service tests (Windows) ✅ (1m8s) — 45 passed, 0 failed; named: `host::tests::{clean_shutdown_clears_safe_mode,crash_loop_enters_safe_mode,outside_window_resets_counter,config_swap_is_atomic}`, `ipc::authz::*`, `ipc::codec::*` (incl. forged report/path rejected), `ipc::server::tests::{dispatch_frame_rejects_garbage,dispatch_frame_round_trips_ping,forged_quarantine_path_frame_refused,oversized_frame_rejected_by_decoder,unauthorized_caller_is_refused}`, `service::tests::{ineligible_record_refused_before_store,ping_and_status_work_for_admin,purge_uses_server_issued_id_only,restore_uses_server_issued_id_only,unauthorized_denied,unauthorized_user_cannot_restore_or_purge,unknown_detection_id_cannot_reach_store,valid_id_revalidates_and_calls_store,valid_id_but_modified_file_refused}`, watcher/resource/scheduler/scan_worker tests; guarded `service_lifecycle_install_start_stop_delete ... ok`. MSRV (Rust 1.95) ✅ (2m46s). Fuzz smoke (Ubuntu, nightly) ✅ (2m53s).
- Latest push (320c254 + this report): CI pending (see PR #5 checks).

## Missing / exact remaining steps (do in order)
1. **Step 1 gaps (security-critical, before finishing step 2):** (a) replace timed-thread read with true overlapped/IO-timeout pipe reads+writes (or equivalent OS timeout) so stalled client cannot leave lingering reader thread; add stalled-client integration test (CI-only, real pipe) that holds connection open and asserts server returns/continues within deadline. (b) CI-only real-pipe DACL/auth test: connect as admin allowed; assert non-admin connect is denied by DACL (needs a non-admin token helper in CI) and remote-client rejection is covered by flag assertion/test where possible. (c) enforce bounded concurrent connections when max_instances>1 (currently single-accept loop). (d) add request-id dedupe/rate-limit tests for flood across window reset and deadline expiry.
2. **Step 2 (complete):** real SCM lifecycle wiring (StartServiceCtrlDispatcher/ctrl handler) that runs host loop, reports START_PENDING/RUNNING/STOP_PENDING/STOPPED, clean shutdown (stop watcher/scheduler/pipe, flush audit), config reload from disk atomically on control trigger; restricted service DACL on service config (installer/CI test only). Persist crash-loop counter across starts in data_dir under existing M2 private-directory/trusted-source verifiers (no cwd/user-writable); tests that tampered counter/config is refused. Identity remains LocalSystem per D-1 (compensating controls). No install/start/stop on dev machine.
3. **Step 3:** real ReadDirectoryChangesW backend in `aegis-common::win32` (unsafe only there) behind event-source trait; wire DebouncedWatcher to real events; overflow=drop+mark dirty+rescan; self-path guard for data_dir/quarantine/audit/log paths; no feedback loop. Wire scheduler + process monitor + scan dispatch (no auto-quarantine on access). Integration tests with fake event source; Windows-only ignored tests for real ReadDirectoryChangesW.
4. **Step 4:** scan-worker restricted-token process with Job Object limits (memory/CPU/time/kill-on-close, no network where feasible), pass read-only handle in / verdict out over pipe/frame protocol; supervisor restarts on crash; fallback to in-process scan only behind explicit debug/test flag. CI-only Windows test with throwaway process/job.
5. **Step 5:** integration tests (CI-only for SCM/real ACL pipes): end-to-end harness (fake event source + real scanner over temp dirs) asserts file write -> debounce -> scan -> detection record/audit, no quarantine side effect; IPC loopback over test pipe name verifies authz/ID-only rule.
6. **Step 6:** independent read-only adversarial review in a FRESH session covering all unsafe blocks (pipe auth bypass, forged requests, ID/path confusion, queue exhaustion, feedback loops, TOCTOU, privilege misuse). Fix real findings with regression tests that fail without fix; final re-review. Update this report.

## Unsafe inventory
- See `docs/development/unsafe-inventory.md` (M3 additions enumerated with reason/SAFETY; all pre-existing win32.rs unsafe lines enumerated). No unsafe outside ADR-016 allowlisted win32 modules.

## Unverified / risks
- Pipe read timeout is best-effort (timed thread + disconnect) not true overlapped IO; possible lingering reader thread on stalled client (bounded by disconnect). Needs step 1a fix.
- No non-admin/remote real-pipe auth integration proof yet (flag present; test is admin-connect only).
- SCM service host skeletal; no service install/start/stop performed on this machine.
- No real ReadDirectoryChangesW backend / no real scan-worker JobObject process yet.
- No end-to-end integration harness / no adversarial review pass yet.
- Local --ignored admin/ACL tests fail in this non-elevated shell only; CI on main/PR green.

## Decisions made
- D-1 LocalSystem + compensating controls (M3); long-term virtual service account + scoped SeBackup/SeRestore.
- D-2 admin-only IPC. D-4 no auto-quarantine on access. D-8 polling process monitor.
- Mutating IPC ops require server-issued opaque IDs only; server revalidates with `QuarantineCandidate::try_new` on own record.
- Unsafe confined to `aegis-common::win32` / `win32_pipe` / `win32_service` (ADR-016 extensions).
- No service/driver/ETW/registry/Defender changes on dev machine; lifecycle tests CI-only guarded.

## Merge recommendation
**Do not merge.** PR #5 is draft/WIP. Step 1 gaps remain security-critical; steps 2-6 incomplete. Requires green CI on latest head + adversarial review before any merge consideration.
