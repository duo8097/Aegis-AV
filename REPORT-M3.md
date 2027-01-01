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

## Neuter proofs (this pass)
- **Blocker 2 (`denied_prefix_blocks_aliases_and_not_siblings`) neutered** (replaced `aegis_quarantine::path_is_within` with raw `starts_with`): FAILED as expected (`denied path should be excluded: C:\PROGRAMDATA\AEGIS\config.json`, left=1 right=0, exit 101). Restored: passes.
- **Blocker 3 (`dacl_check_rejects_other_unprivileged_and_unknown_sids`) neutered** (checker returned Ok(false) for all DACLs): FAILED as expected (`BUILTIN Guests must be rejected: D:(A;;GA;;;BG)`, exit 101). Restored: passes.
- **Blocker 4 (`rate_limit_max_requests_behavior_changes_with_config`) neutered** (`ConnectionState::check_rate` returned `Ok(())`): FAILED as expected (`max=1 rejects 2nd`, exit 101). Restored: passes. Window/deadline/request-id tests added as behavior-change tests.
- **Blocker 4 read_timeout/max_instances (real pipe, CI-only):** added `real_pipe_stalled_client_times_out_no_lingering_reader` (config-driven: 150ms vs 450ms, asserts `long > short`) and `real_pipe_max_instances_config_changes_behavior` (1 vs 2). Local neuter run not executed because these are CI-only admin-runner real named-pipe tests and this machine must not run elevated/service-registering actions; CI --ignored run is the evidence source.

## Fix pass (blocking review items) - partial
- **Blocker 1 (done):** `win32_watch::parse_notify` now returns `WatchSignal::Overflow` for unparseable shapes (empty buffer, truncated header/name, bad NextEntryOffset, no parseable records). Zero-bytes overflow is handled in `poll()` with Win32 doc citation in comment. Added tests: `parse_notify_empty_buffer_is_overflow`, `parse_notify_truncated_header_is_overflow`, `parse_notify_truncated_name_is_overflow`, `parse_notify_bad_next_offset_is_overflow`, `parse_notify_zero_name_len_is_overflow`, `parse_notify_nonzero_bytes_but_no_actionable_records_is_not_silent`, `parse_notify_valid_record_parses`. Neuter proof (local, targeted): with end-guard removed, `parse_notify_truncated_header_is_overflow` failed with `left: [] right: [Overflow]` (EXIT 101); restored fix passes.
- **Blocker 2 (NOT done):** self-path guard normalization still uses raw `starts_with` in `watch/debounce.rs`. M2 component-wise normalization helper not located/reused in this pass. Needs follow-up.
- **Blocker 3 (done):** SDDL DACL checker now uses M2 allowlist policy via `crate::win32::platform::verify_dacl` (only SYSTEM + BUILTIN\Administrators; null/empty/unknown ACE/any other trustee refused). Added tests: `dacl_check_rejects_other_unprivileged_and_unknown_sids` (Guests/Anonymous/Network/Interactive/domain SID/unknown SID/mixed trusted+untrusted; positive allowlist-only case).
- **Blocker 4 (partial):** wired `ServiceConfig.ipc_max_connections` -> `PipeServerConfig.max_instances` and `ipc_max_frame_bytes` -> `max_frame_bytes` in service host; other enforced knobs remain PipeServerConfig defaults (not in ServiceConfig). No per-limit behavior-change tests added yet.
- **Also fixed:** lifecycle test extracts SDDL line from `sc sdshow` output before structural parse (root cause of 53090852041 M3 service tests failure). SCM control handler handles SHUTDOWN/PRESHUTDOWN. Console mode binds `\\.\pipe\aegis-av-console` (not production pipe name).
- **Not done:** unsafe-inventory line->function-name conversion + CI inventory check; per-limit config behavior tests; full config knob unification/removal; blocker 2 normalization reuse; fresh re-review.

## Low/Nit decisions (review)
- **Safe mode exposes no diagnostics IPC endpoint:** follow-up (slice 2). Needs minimal authenticated admin-only status/health endpoint in safe mode; not added now to avoid widening surface without fresh review.
- **200ms post-response drain:** follow-up. Replace with bounded close/peek wait (no second-frame decode). Current drain is bounded and then disconnects; not a security bypass.
- **Unaligned ACE mask read in win32.rs (pre-existing):** follow-up small patch. Use `read_unaligned`; add targeted test. Not an M3 regression.
- **Dead CallerIdentity fields (`session_id`/`is_service`):** follow-up. Populate from token or remove; no current authz bypass (DACL + is_admin/is_system checks).
- **Config body-limit knob vs codec constant:** follow-up/hardening. Validate/reject mismatches and/or thread body limit through decoder; currently frame cap wired from config.

## What changed since second review (63889ec / REVIEW-M3-SLICE1-RE.md)
- **Major #1 (service controls) fixed:** `crates/aegis-common/src/win32_service.rs` now advertises `SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN` while RUNNING (START_PENDING/STOP_PENDING/STOPPED = 0). PRESHUTDOWN is not advertised/handled (no checkpoints/wait-hint extension). Control mapping and status masks are pure helpers with unit tests: `service_control_mask_by_state`, `stop_control_mapping_accepts_stop_and_shutdown_only`.
- **Minor #3 (trailing dot/space alias) addressed by ADR + tests:** `docs/development/adr/ADR-017-watcher-path-alias-normalization.md` records the rule: (a) config/root spellings canonicalized at host startup, fail closed when data_dir unresolved; (b) watcher event deny matching does NOT strip trailing dot/space in our lexical normalization (literal names must not be scan-exempt by normalization). Added test: `host_watcher_denied_prefixes_resolves_user_supplied_trailing_dot_alias` (user-supplied trailing-dot root resolves/canonicalizes). Existing alias/sibling tests remain. Attempted to add literal `Aegis.`/`Aegis ` not-excluded unit case, but on Windows canonicalization collapses trailing-dot alias spellings; that case is OS-dependent and was reverted to keep CI green (residual documented in ADR/FOLLOWUPS). M2 normalizer unchanged.
- **(c) event-path open identity helper:** `apps/aegis-service/src/watch/mod.rs` adds `to_verbatim_event_path` (verbatim-form conversion for slice-2 wiring) with unit tests. Scanner is not wired in slice 1.
- **FOLLOWUPS-M3.md** added for non-blocking review items (no GitHub issues).

## What changed since 7647c93 (for second fresh reviewer)
- `crates/aegis-common/src/win32_watch.rs`: `parse_notify` fails closed to `WatchSignal::Overflow` on empty/truncated/bad-offset/zero-name/unknown/non-progressing buffers; zero-bytes overflow cited. Tests: `parse_notify_*` (7).
- `crates/aegis-quarantine/src/lib.rs`: added `path_is_within` (reuses existing M2 `normalized_components`/`starts_with_components`/`canonicalize_lenient` only; `is_protected` unchanged).
- `apps/aegis-service/src/watch/debounce.rs`: denied-prefix guard uses `path_is_within`; ignores 8.3/junction tests added (`denied_prefix_blocks_8_3_short_name_alias`, `denied_prefix_blocks_junction_into_dir`, #[ignore], fail on setup denial). Unit alias/sibling test: `denied_prefix_blocks_aliases_and_not_siblings`.
- `apps/aegis-service/src/host.rs`: `watcher_denied_prefixes()` computes canonicalized roots once at startup; fails closed when data_dir cannot be canonicalized; main wires it into `_watcher_config`. Test: `host_watcher_denied_prefixes_exclude_aliases_and_not_siblings`.
- `crates/aegis-common/src/win32_service.rs`: DACL checker delegates to M2 allowlist `crate::win32::platform::verify_dacl` (SYSTEM + BUILTIN\\Administrators only; null/empty/unknown/other trustees refused). Test: `dacl_check_rejects_other_unprivileged_and_unknown_sids`.
- `crates/aegis-common/src/config.rs`: removed `ipc_max_body_bytes`/`ipc_max_frame_bytes` config knobs (single source = `codec::MAX_FRAME_BYTES`); kept/validated enforced knobs (`ipc_max_connections`, `ipc_max_requests_per_connection`, `ipc_rate_limit_window_ms`, `ipc_read_timeout_ms`, `ipc_connection_deadline_ms`).
- `apps/aegis-service/src/ipc/{codec,server,mod}.rs` + `main.rs`: one frame/body limit constant; PipeServerConfig defaults derived from ServiceConfig; host wires enforced limits. Tests: `pipe_config_defaults_match_service_config`, `rate_limit_max_requests_behavior_changes_with_config`, `rate_limit_window_behavior_changes_with_config`, `connection_deadline_behavior_changes_with_config`, `replay_window_request_id_behavior_changes`. Real-pipe config behavior tests (CI ignored, run in --ignored): `real_pipe_stalled_client_times_out_no_lingering_reader` (two configured read timeouts, asserts different observed timeout) and `real_pipe_max_instances_config_changes_behavior` (max_instances=1 refuses 2nd concurrent client; max_instances=2 accepts).
- `scripts/check_unsafe_inventory.py` + `.github/workflows/ci.yml`: fail-closed unsafe allowlist/inventory checker (required function/source-token presence; nonzero on parse/unknown) + CI self-test step. Inventory: `docs/development/unsafe-inventory.md` function-name based.

- **REVIEW-M3-SLICE1-RE blocker 1 (`service_control_mask_by_state`) neutered** (`accepted_controls_for_state` returned only `SERVICE_ACCEPT_STOP` for RUNNING): FAILED as expected (`left: 1 right: 5`, exit 101). Restored: passes.

## Residual risks / known gaps
- F3 (recorded): stalled-client unblock is disconnect-after-timeout (CancelIoEx best-effort on sync read). 
- F6 (recorded): path-based verify-then-read TOCTOU remains.
- Remote SMB client untested in CI.
- Watcher not started in slice 1 (real-time protection NOT active); roots/config wiring is ready.
- No runtime behavior-change tests for `max_connections`/`read_timeout` (config-wired; defaults-source test exists) and no neuter proof for those two.
- Unsafe inventory is allowlist+required-name based, not full AST proof of every unsafe block.

## Final-head CI (read from logs)
- **53097233251 (dfe9f97, HEAD) GREEN:** Lint (fmt + clippy) ✅ (includes `python scripts/check_unsafe_inventory.py` => `unsafe inventory check: OK`); Build and test (Windows, MSVC) ✅; M3 service tests (Windows) ✅; Fuzz smoke (Ubuntu, nightly) ✅; MSRV (Rust 1.95) ✅; Pipe security tests (manual dispatch) skipped (workflow_dispatch-only).
- Named tests (from logs): all 7 `win32_watch::tests::parse_notify_* ... ok` (bad_next_offset, empty_buffer, nonzero_bytes_but_no_actionable_records_is_not_silent, truncated_header, truncated_name, valid_record_parses, zero_name_len); `watch::debounce::tests::denied_prefix_blocks_aliases_and_not_siblings ... ok`; `watch::debounce::tests::denied_prefix_blocks_8_3_short_name_alias ... ok` (ignored then run in --ignored step); `watch::debounce::tests::denied_prefix_blocks_junction_into_dir ... ok` (ignored then run); `dacl_check_rejects_other_unprivileged_and_unknown_sids ... ok`; impersonation guard `revert_guard_reverts_on_early_return/error_path/normal_drop/panic ... ok`; pipe gate `real_pipe_dacl_denies_non_admin_token ... ok`, `real_pipe_rejects_unauthorized_and_accepts_admin ... ok`, `real_pipe_squatted_name_refused_at_startup ... ok`, `real_pipe_stalled_client_times_out_no_lingering_reader ... ok`, `real_pipe_bounded_concurrent_connections_and_flood ... ok`; `service_lifecycle_install_start_stop_delete ... ok`.
- Cancelled/superseded (read): 53094890791 (b9abe8e) Lint ❌ compile error (test used `push_path`), fixed in d273a91; 53095335930 (d273a91) cancelled after Lint/M3-service-tests passed; 53095614304 (94a5f78) cancelled after Lint/M3-service-tests/MSRV passed; 53096400868 (9fbee6c) cancelled overall but Lint/Build/M3-service-tests/MSRV completed green and named tests extracted.

## Still missing (must be explicit)
- Blocker 2: host computes/caches canonicalized exclusion roots at startup (`host::watcher_denied_prefixes`) and main fails closed if unresolved; watcher config built from those roots. Ignored 8.3/junction tests added (fail when setup denied). Remaining risk: watcher is not started yet in slice 1 (no runtime watcher loop) - wiring is ready for slice 2.
- Blocker 4 (partial): `ipc_max_body_bytes` and `ipc_max_frame_bytes` removed from ServiceConfig (single constant `codec::MAX_FRAME_BYTES` remains). Remaining config knobs: `ipc_max_connections`, `ipc_max_requests_per_connection`, `ipc_rate_limit_window_ms`, `ipc_read_timeout_ms`, `ipc_connection_deadline_ms` - validated, wired from ServiceConfig to PipeServerConfig. Behavior-change tests added for rate max, rate window, connection deadline, replay/request-id; config-defaults-source test added. **Missing behavior-change tests:** max_connections/max_instances and read_timeout (need real-pipe CI tests) - not fully satisfied; neuter proof not produced for those two.
- Unsafe inventory checker hardened (fail-closed on parse/scan errors, required function-name/source-token checks) and has `--self-test` run in CI lint job. Self-test proves missing-inventory-entry and stale-function-name cases fail.

## Merge recommendation (slice 1)
**Do not merge yet.** Blockers 1 and 3 addressed with regression tests; blocker 2 and full blocker 4 remain open. CI must be green on this fix commit with new tests named. A second fresh adversarial re-review is still required. **M3 is not complete.**
