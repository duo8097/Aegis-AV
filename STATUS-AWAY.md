# STATUS-AWAY (historical handoff snapshot, 2026-12-30)

> Historical note: this file records an autonomous run at the time it was made.
> PR #1 (m2 -> main) has since been merged into `main`; branch `m3` continues work.

Base decision (preflight at the time): `git fetch --all --prune` done. PR #1 (`m2 -> main`,
OPEN at the time, head `282d77f`) was **not merged** then, so new work was based
on `origin/m2` (`282d77f`). No main touched, no PR merged, no pushes during that run,
no GitHub issues, no services/drivers/ETW/registry/Defender changes, no installs.

## Branch / commit map (local only)

- `m3-design` (this branch, based on `origin/m2`): `c1325c5` docs(M3) design, plus this STATUS-AWAY commit.
- `m2` (local, ahead of `origin/m2`; NOT pushed): `f10b49d` release-bypass proof
  test, `cfb96db` FOLLOWUPS.md (LOWs). Origin `m2` remains `282d77f`.
- `build-opt` (local only, independent): `5e98ab2` sccache/CI cleanup on top of
  `3c20565` (original perf commit, itself based on `m2@bde6fef`).
- `main` untouched (`9a206a9`).

## Task 1 — debug bypass audit (m2, local commits only)

### What the bypass is / what it bypasses
- Symbol: `insecure_private_directory_allowed()` in
  `apps/aegis-cli/src/main.rs:1986-1993`, gated on the env var
  `AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR` (`main.rs:38`).
- It bypasses **two** security controls when active:
  1. **Private-directory ACL verification/provisioning** (`ensure_private_directory`,
     `main.rs:1680-1687`): skips `verify_private_path` / the icacls provisioning
     path and returns `Ok(())` after a loud `eprintln!` warning. Also used by
     `open_scan_cache` (`main.rs:681,701,711`) to skip refusing a user-owned
     data/state/db path.
  2. **Privileged-source trust checks** (`trusted_source_checks_enforced`,
     `main.rs:2364-2374`, used by `verify_trusted_source`/config resolution at
     `main.rs:2341,2388`): skips the "config/signature DB/YARA rules must live in
     a protected (SYSTEM/Administrators-owned, no untrusted writers) location"
     check, again with a loud warning.
- The warning string is explicit ("debug build only. Never use this outside tests.")
  and is emitted on stderr on every activation.

### How it is gated (exact)
- `insecure_private_directory_allowed()` returns `false` immediately when
  `!cfg!(debug_assertions)` (`main.rs:1988-1990`). Only in debug-assertion builds
  does it consult the env var (and it rejects the value `"0"`/empty).
- This is a **compile-time gate** (`cfg!(debug_assertions)`), not a runtime-only
  flag: in a release build (`--release`, which disables debug assertions by
  Cargo's default profile) the function is a constant `false` path. No
  non-default cargo feature is involved.
- The integration tests opt in via the env var (`tests/cli.rs:23,27`,
  `tests/m2.rs:17,37`) and rely on debug builds — which is why the test-only
  escape exists.

### Is it reachable in a release build?
**No.** It is NOT reachable in a release build. Evidence:
1. Source gate: `if !cfg!(debug_assertions) { return false; }` (compile-time).
2. Release binary string scan (real):
   - `cargo build --release -p aegis-cli --locked` -> exit 0
     (`Finished release profile [optimized] in 9m 59s`, `aegis.exe` produced).
   - `'AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR' present in release binary: False`
   - `'Never use this outside tests' present: False`
   (The env-var name and the bypass warning string are absent from the release
   binary.)
3. Release-only test (real, compiled + run under `--release`): added
   `tests::insecure_bypass_is_unreachable_in_release_builds`
   (`main.rs`, `#[cfg(not(debug_assertions))]`). It sets the env var to the active
   value and asserts `!insecure_private_directory_allowed()` and
   `trusted_source_checks_enforced()`. Run:
   - `cargo test --release -p aegis-cli --bin aegis --locked -- insecure_bypass --nocapture`
     -> `test tests::insecure_bypass_is_unreachable_in_release_builds ... ok`
     `test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 61 filtered out` (exit 0).
   (This test is compiled only in release/non-debug-assertion builds, so it cannot
   give a false sense of security in a normal debug `cargo test`.)

No fix to the gate was needed (it was already compiled out of release builds); the
work was the audit + the release-only proof.

### Real fmt/clippy/test output (Task 1, on m2)

- `cargo fmt --all -- --check` -> `fmt exit: 0`
- `cargo clippy --workspace --all-targets --locked -- -D warnings` ->
  `Finished dev profile [unoptimized + debuginfo]` / `clippy exit: 0`
- `cargo test --workspace --locked` -> `test exit: 0`. Per-suite results:
  - `aegis` (bin): 55 passed; 0 failed; 6 ignored
  - `cli.rs`: 16 passed; 0 failed; 1 ignored
  - `m2.rs`: 13 passed; 0 failed; 0 ignored
  - `aegis-common` (lib): 88 passed; 0 failed; 5 ignored
  - `logging_console`: 1 passed; 0 failed
  - `aegis-core`: 0/0, `aegis-database`: 16/0, `aegis-detection`: 38/0,
    `aegis-heuristics`: 32/0, `aegis-quarantine`: 62/0, `aegis-recovery`: 0/0,
    `aegis-resource`: 0/0, `aegis-scanner`: 59 passed; 0 failed; 12 ignored,
    `aegis-service`: 0/0, `aegis-signatures`: 23/0 (+ bin 0/0), `aegis-updater`: 0/0,
    all 12 doc-test crates 0/0. (Aggregate consistent with the ~403 passed / 0 failed baseline; +1 release-only test exists but only under `--release`.)

### FOLLOWUPS.md
- `FOLLOWUPS.md` added at repo root (m2, local commit `cfb96db`) recording the 3
  LOW findings from `REVIEW-M2-FINAL.md` §4 verbatim by meaning (F-1
  create_dir_all TOCTOU window `main.rs:1676-1678`; F-2 no integration test for
  first-run fail-closed privileged-source path; F-3 `digest_recheck_failed`
  substring classification `engine.rs:83-86`). No GitHub issues created.

## Task 2 — build-opt cleanup (build-opt branch only)

### Changes (commit `5e98ab2` on `build-opt`)
- `.cargo/config.toml`: removed `rustc-wrapper = "sccache"` (repo-level wrapper
  broke clones without sccache). Kept `jobs = 3` and the gnu `rust-lld` linker.
  Added comment documenting per-machine enablement via `RUSTC_WRAPPER=sccache`
  env or user `%USERPROFILE%\.cargo\config.toml`.
- `.github/workflows/ci.yml`: set `RUSTC_WRAPPER=sccache` and
  `CARGO_INCREMENTAL=0` in each job env (incremental off in ephemeral CI);
  pinned `mozilla-actions/sccache-action` by full commit SHA
  `fc920bf0ec8de6ee65d409111f7ec508035751ba` (v0.0.11 tag, resolved via
  `gh api` tag->commit); gated `SCCACHE_GHA_ENABLED` to
  `${{ (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && 'true' || 'false' }}`
  so fork pull_request runs do NOT share/read/write the GHA cache (sccache still
  installed so the wrapper resolves, but no shared backend for untrusted PRs).
- `BUILD-OPT-REPORT.md`: updated with measured-vs-theoretical framing and a
  "Cleanup applied" section. Original measured numbers preserved (real, from the
  original optimization run): clean warm-cache rebuild 2817 s -> 246.6 s (11.4x),
  cold 517.8 s (incl. running tests) vs 2817 s build-only baseline, 100% warm
  hit rate (318/318), target dir 37.2 GB -> ~9.3 GiB. Theoretical items labeled
  (jobs=3 A/B not isolated; LTO binary-size/perf not benchmarked; CI runner
  savings not benchmarked).

### Real fmt/clippy/test output (Task 2, on build-opt)

- `cargo fmt --all -- --check` -> `fmt exit: 0`
- `cargo clippy --workspace --all-targets --locked -- -D warnings` ->
  `Finished dev profile [unoptimized + debuginfo]` / `clippy exit: 0`
- `cargo test --workspace --locked` (with `RUSTC_WRAPPER=sccache` set in env) ->
  `test exit: 0`. Per-suite: aegis bin 54 passed/0 failed/6 ignored; cli.rs 16/0/1;
  m2.rs 13/0/0; aegis-common 86/0/3; logging_console 1/0/0; aegis-database 16/0;
  aegis-detection 38/0; aegis-heuristics 32/0; aegis-quarantine 61/0;
  aegis-scanner 59/0/12; aegis-signatures 23/0; others 0/0; doc-tests 0/0.
  (Counts differ from m2 head because build-opt is based on m2@bde6fef — expected,
  independent branch.)

## Task 3 — M3 design (m3-design branch, no code)

- `docs/development/m3-design.md` (commit `c1325c5`) — design only, no
  implementation, no service/registry/ETW/driver actions.
- Covers all requested points: (1) service architecture (NT SERVICE\AegisService
  virtual account least-privilege, restricted SID, SCM recovery + crash-loop safe
  mode, clean shutdown, atomic config reload); (2) IPC (length-prefixed framed
  named pipe, explicit DACL, client SID/token verification, server image
  verification, per-request auth matrix, admin-only quarantine/restore/purge,
  message size caps, versioning, no impersonation, fuzz target `ipc_message`);
  (3) file monitoring (ReadDirectoryChangesW, debounce/coalesce, scan-after-close
  with bounded lock retry, bounded queue, overflow => drop + mark-dirty + rescan
  never silent, self-path feedback-loop prevention, network/removable opt-in);
  (4) process monitoring options without a driver (polling default; WMI/ETW/AMSI/
  minifilter limits stated honestly; ETW/AMSI = M4, minifilter later); (5) policy
  (NO auto-quarantine on access by default; reuse M2 QuarantineCandidate
  eligibility; audit+surface detections; fail-open/fail-closed matrix argued);
  (6) resource manager (budgets, below-normal/idle priority, I/O throttling,
  battery/load pause, PLAN §7 targets + how to measure); (7) self-protection M3
  vs M5; (8) test plan (trait-faked unit/integration in temp dirs; VM/CI-runner-
  only SCM/watcher/DACL/perf tests listed; never on this machine); (9) threat-model
  additions (IPC-13/14, CFG-17..20, Q-19, PAR-17), fuzz targets, dependency
  candidates with license/MSRV notes, ADR-024..028 proposed, parallel split with
  non-overlapping file ownership, 10 numbered owner decisions with safe defaults.

## Decisions made without you (safe defaults) — reasons

1. **Did not "fix" the bypass in code** — it is already compiled out of release
   (`cfg!(debug_assertions)`). Changing it would be churn with no security gain;
   added a release-only proof test instead. (Safest correct action.)
2. **Filed the 3 LOWs as `FOLLOWUPS.md` in-repo, not GitHub issues** — per your
   explicit instruction (public repo; you decide disclosure).
3. **build-opt based unchanged on its existing lineage** (m2@bde6fef + perf
   commit) and not rebased onto latest m2 — keeps it independent, avoids mixing m2
   fixes into the perf branch.
4. **sccache wrapper moved to env/user config (not just deleted)** and CI sets
   `RUSTC_WRAPPER=sccache` explicitly — preserves CI caching while making clones
   without sccache build.
5. **Untrusted-PR cache sharing prevented by gating `SCCACHE_GHA_ENABLED`** on
   same-repo / non-PR only (not by disabling sccache) — keeps fork PR builds
   working (sccache local ephemeral) without read/write of shared cache.
6. **Did not pin the fuzz nightly on build-opt** — that pin is an m2 fix; changing
   it on build-opt would mix branches. Noted in BUILD-OPT-REPORT.
7. **M3 defaults (recorded as D-1..D-10, now owner-approved with recommended
   defaults; see m3-design.md §14):** LocalSystem for M3 with compensating controls
   (D-1, reconciled per §1.3a/b); admin-only IPC; length-prefixed JSON with
   deny_unknown_fields + size cap; DACL-only integrity (no custom crypto); defer
   USN to M3.1; overflow = drop+mark-dirty+rescan; watch user-writable areas only;
   polling process monitor (no WMI, misses short-lived processes; ETW in M4); no
   auto-quarantine on access; no async runtime; plus D-11 scan-worker
   (design now, land M3.1) and pipe flags FILE_FLAG_FIRST_PIPE_INSTANCE |
   PIPE_REJECT_REMOTE_CLIENTS.
8. **STATUS-AWAY committed on m3-design** (not left untracked) so it lives on the
   branch as requested.

## Open questions (need your decision)

- D-1..D-10 in `docs/development/m3-design.md` §14 (service identity, IPC
  audience/format/integrity, USN deferral, overflow, watch scope, process
  monitor, auto-quarantine, async runtime).
- Whether to extend M2 private-dir allow-list to the service SID in M3 Phase 0
  (design assumes yes; needs ADR/owner ok).
- Whether build-opt should be rebased onto current m2 before a PR (it currently
  lacks m2's later CI/test fixes by design).
- How to disclose/track F-1..F-3 (kept local in FOLLOWUPS.md per instruction).
- Confirm the sccache-action SHA pin is acceptable (v0.0.11 ->
  `fc920bf0ec8de6ee65d409111f7ec508035751ba`).

## What is unverified / not run

- No cargo run on m3-design (docs-only). No fmt/clippy/test needed for design
  commit; m2/build-opt were validated.
- The release binary was built and string-scanned and the release-only test ran;
  I did NOT run the full test suite under `--release` (long on this machine) —
  only the targeted `insecure_bypass` test. Debug full suite passed.
- build-opt validation was run on the build-opt codebase (based on m2@bde6fef),
  not on m2 head — by design (independent branch).
- No VM/SCM/watcher/pipe-DACL integration tests (and none were run on this
  machine, per instructions).
- No `cargo deny`/MSRV/license audit for the *candidate* M3 deps (they are not
  added; only documented).
- I did not re-measure build-opt timings after the cleanup (config flags
  unchanged; wrapper moved to env). Original measured numbers are preserved and
  labeled.

## Exact commands for you to review / push each branch

```powershell
# review m2 (local, 2 commits ahead of origin/m2, NOT pushed)
git switch m2
git log --oneline --decorate -5
git show --stat f10b49d cfb96db
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# push ONLY when you decide:
# git push origin m2

# review build-opt (local only)
git switch build-opt
git log --oneline --decorate -5
git show --stat 5e98ab2
$env:RUSTC_WRAPPER='sccache'   # optional, matches CI
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# push / open PR ONLY when you decide (keep independent of m2):
# git push -u origin build-opt

# review m3-design (local only, docs-only)
git switch m3-design
git log --oneline --decorate -5
git show --name-only c1325c5
# read: docs/development/m3-design.md  (and this STATUS-AWAY.md)
# push ONLY when you decide:
# git push -u origin m3-design
```

All work from that run was local at the time of writing. (Subsequent pushes/merges happened later per owner instructions.)

