# REVIEW-M2 fixes (branch `m2`)

Status: complete through round 4. All five groups are committed on `m2`
(pushed through `bde6fef`); every regression test below was verified to
fail against the pre-fix code or a neutered fix, as described per group.
The *CI follow-up* section records the Windows `--ignored` failure on run
`52252367752`, its root cause and the reorder fix for it. The *Round-2
follow-up* section records the second review's findings and their fixes
(`ed538ad`, `1e335ee`, `2966adc` + doc/nit commits) — reviewed in round
3 (PUSH verdict, 0 Blocker / 0 Major) and **pushed as
`bde6fef..63f0f1c`**. CI run `52321245915` on that push passed MSRV and
fuzz-smoke but failed one non-ignored Windows test whose ACL setup
turned out to depend on the runner's ambient temp layout; the *CI run
52321245915 follow-up* section records the root cause and its fix,
reviewed in round 4 (PUSH verdict, 0 findings below NIT) and **pushed as
`63f0f1c..2ee180d`**. CI run `52434913153` on that push ran the
Windows `--ignored` step for the first time: 5 of the 8 admin-only
tests passed and 3 failed; the *CI run 52434913153 follow-up* section
records both root causes, their fixes and the upstream fuzz-smoke
failure — all **pushed as `2ee180d..53e9e17`** (4 commits: the
file-grant fix, the audit-owner test premise, the fuzz-nightly pin and
this doc pass) and verified green on CI run `52670489850` (see the
*CI run 52670489850* section: all three jobs pass, every admin-only
test passes). Round-3/round-4 doc
findings R3-1, R3-2, R3-3, R3-4 and R4-1 are folded into the sections
below in the same pass.

## Findings → commits → regression tests

| Group | Findings | Commit | Regression tests (fail before the fix) |
|-------|----------|--------|-----------------------------------------|
| 1 | B1 Win32-API path derivation | `95bd705` | `system_directories_are_absolute_local_and_canonical`, `local_directory_validation_rejects_relative_and_unc_paths`, `system_directories_ignore_a_scrubbed_or_poisoned_environment`, `protected_paths_ignore_a_scrubbed_or_poisoned_environment` |
| 2 | M9 type-enforced quarantine candidate | `7b563cf` | `partial_and_skipped_malicious_reports_are_rejected`, `complete_malicious_hash_or_yara_report_is_accepted`, `a_candidate_exists_exactly_for_complete_malicious_eligible_reports` (proptest), `incomplete_reports_never_build_a_candidate` (proptest), `non_malicious_or_heuristic_only_reports_never_build_a_candidate` (proptest) |
| 3 | M1 config/signature/YARA loading from writable locations | `bc002c8` | `privileged_runs_refuse_to_adopt_a_configuration_from_the_current_directory`, `ordinary_runs_still_auto_load_a_configuration_from_the_current_directory`, `privileged_runs_refuse_a_configuration_file_in_a_user_writable_location`, `privileged_runs_refuse_a_signature_database_in_a_user_writable_location`, `privileged_runs_refuse_yara_rules_in_a_user_writable_location`, `privileged_runs_refuse_missing_detection_sources_below_a_writable_parent` (+ ignored: `privileged_runs_accept_detection_sources_in_a_protected_location`) |
| 4 | M2/M3/M4 admin shares, strict ACL verifier, data-dir root | `13a58c9` | `administrative_shares_normalize_to_drive_roots`, `admin_share_aliases_of_system_paths_are_protected`, `volume_and_device_namespace_paths_are_protected`, `read_only_ace_to_users_is_rejected`, `deny_ace_to_users_is_rejected`, `object_ace_to_users_is_rejected`, `empty_dacl_is_rejected`, `system_and_administrators_aces_are_accepted`, `quarantine_provisioning_starts_at_the_data_directory_root`, `audit_opening_starts_at_the_data_directory_root`, `audit_verify_starts_at_the_data_directory_root` (+ ignored: `read_only_ace_on_a_private_directory_is_rejected`, `scan_cache_refuses_a_user_owned_database`, `audit_verify_refuses_a_user_owned_audit_directory`) |
| 5 | M5, M6, M7, M8, M10, M11 | `f987a10` | `refused_provisioning_creates_nothing`, `provisioning_never_creates_through_a_junction` (M5); `failed_digest_recheck_never_refreshes_a_clean_entry` (M5/M8); `acl_targets_are_validated_before_icacls_runs`, `pinning_detects_a_directory_swapped_for_a_junction` (M5); `copy_fallback_refuses_swapped_bytes`, `junction_swap_defeats_canonicalize_but_not_the_pinned_parent` (M6); `quarantine_handle_refuses_concurrent_writers`, `a_file_rewritten_after_hashing_is_refused_before_the_delete`, `a_hard_linked_file_is_not_quarantined` (M11); `open_removes_orphan_objects_from_a_crashed_capture`, `a_row_without_its_object_stays_visible_after_open` (M7); `digest_recheck_failure_separates_skips_from_real_errors` (M8); `parse_registry_command_rejects_unc_and_device_paths` (M10) |

### Group-5 proof (baseline → neuter → restore)

1. **Baseline**: `git stash push` of the six group-5 files, then the 14 new
   test names run against pre-fix HEAD — every binary reports `0 passed`,
   `N filtered out` (the tests do not exist yet). Log:
   `proof-baseline.log`.
2. **Neuter**: each fix disabled in place (early `return` / `if false &&`
   with `// NEUTERED` markers; 11 sites across the six files): containment +
   redirection check in `ensure_private_directory`, `validate_acl_target`,
   `PinnedPath::verify`, `FILE_SHARE_READ` → `+ FILE_SHARE_WRITE`,
   `digest_recheck_failed` → `false`, UNC rejection in `normalize_candidate`,
   `reconcile_orphan_objects` → `Ok(())`, hard-link refusal, pre-delete
   `verify_source_unchanged`, copy-time hash check.
   `cargo test --workspace --no-fail-fast` over the 14 names: **13 of 14
   FAIL** (the 14th, `a_row_without_its_object_stays_visible_after_open`,
   passes by design — it is the negative guard proving reconciliation never
   drops rows). Log: `proof-neutered2.log`.
3. **Restore**: originals restored from fresh backups (0 `NEUTERED` markers
   remain), files touched so cargo re-fingerprints them, then
   `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --
   -D warnings` and the full `cargo test --workspace` all pass again.

## Deviations and notes

- **Redesigned test**: `a_file_rewritten_after_hashing_is_refused_before_the_delete`
  originally opened the source with permissive share modes while expecting a
  refusal; `open_for_quarantine` (correctly) opens with `FILE_SHARE_READ`
  only, so a coexisting writer is refused by construction. The test now uses
  `std::fs::File::open` (permissive shares) and covers both re-check branches:
  an in-place rewrite trips the `FileFingerprint`/`last_write_time` mismatch
  ("while it was being quarantined"), and a second sub-check re-pins the
  identity with a stale `modified` to cover the "rewritten" branch. The
  concurrent-writer refusal itself is covered by
  `quarantine_handle_refuses_concurrent_writers`. Production error strings
  were not changed.
- **`a_row_without_its_object_stays_visible_after_open` passes under the
  neutered build on purpose** — it asserts reconciliation must *not* remove
  rows, so a no-op reconciliation satisfies it. It is listed as a group-5
  test but not part of the 13/14 failing set.
- **No test was weakened or deleted**; no check was disabled to make
  anything pass.
- **Ignored / admin-only tests**: `cargo test --workspace -- --ignored`
  was run **without elevation** (no elevated shell was used). 14 ignored
  tests pass; 8 fail — every failure is an admin-only test hitting
  `Access denied` / `icacls /setowner` / "requires administrator
  privileges":
  `tests::provisioning_clears_explicit_and_inherited_aces`,
  `tests::provisioning_repairs_a_permissive_existing_child`,
  `tests::privileged_runs_accept_detection_sources_in_a_protected_location`,
  `tests::scan_cache_refuses_a_user_owned_database`,
  `tests::audit_verify_refuses_a_user_owned_audit_directory`,
  `win32::tests::administrator_account_ace_is_rejected_on_purpose`,
  `win32::tests::private_administrator_directory_is_accepted`,
  `win32::tests::read_only_ace_on_a_private_directory_is_rejected`.
  These require an elevated shell and are excluded from the default test
  step by `#[ignore]` (the CI workflow runs them explicitly in its own
  `--ignored` step); they were not attempted with elevation per
  instructions.
- Tests touch only test-created directories under the system temp dir; no
  real `%PROGRAMDATA%\Aegis`, registry, Defender or malware is involved.
- The build-optimization changes (`.cargo/config.toml`, `Cargo.toml`
  profiles, sccache step in `.github/workflows/ci.yml`) live on a
  separate local branch `build-opt`. They are deliberately **not** part
  of any fix commit and are not pushed.

## CI follow-up: Windows `--ignored` step failure (run `52252367752`)

The push of `5aa151d..bde6fef` passed MSRV (Rust 1.95) and fuzz-smoke
(Ubuntu) but failed the Windows job at **Run ignored filesystem tests**:
the same 8 admin-only tests listed above failed on the elevated runner
while every other ignored test passed.

**Root cause** (M5's per-step sequence): `apply_private_dacl` pins the
path, rejects a reparse point, runs one `icacls` step and re-opens the
path by name to re-check the pin — after *every* step. The committed
order was `/reset → /inheritance:r → /grant:r → /setowner`. Between
`/inheritance:r` and `/grant:r` the directory's DACL is momentarily
**empty**, and a zero-access `CreateFileW` still performs a DACL check:
an empty DACL denies *everyone*, so the post-step re-check failed with
`os error 5` and `PinnedPath::verify` reported "disappeared while it
was being modified" — even on the elevated runner. A local matrix
experiment (fresh → after `/reset` → after `/inheritance:r` → after
`/grant:r`) confirmed it: the 0-access re-open succeeds only while an
allow ACE for the caller exists and fails with error 5 on the empty
DACL.

**Fix** (no check weakened): the steps are reordered to
`/reset → /grant:r → /setowner → /inheritance:r` — inheritance removal
runs **last**. The final state is identical (owner `S-1-5-32-544`, DACL
of exactly the two explicit ACEs SYSTEM and Administrators), but while
the sequence runs the directory always carries an allow ACE for the
caller, so every post-step pin re-check can re-open it. The *Window
safety* doc comment on `apply_private_dacl` records the invariant:
intermediate states never grant more than the final state — below an
allowed root the parent must pass `verify_private_path` before any step
runs (enforced in code since `ed538ad`), so the ACEs lingering
mid-sequence are exactly SYSTEM and Administrators; the root itself
bootstraps first and its mid-sequence window inherits from the
directory above it — empty on first provisioning, and on every later
run a populated root whose children are already private, leaving only
the root's own listing/create transiently inherited — and nothing is
written into, read from, or trusted of the directory
until `apply_private_dacl` and `verify_private_path` have both
returned `Ok`.

**Also part of this follow-up**:

- `PinnedPath::verify` now distinguishes a vanished path (`NotFound`:
  "disappeared while it was being modified (os error N)") from a path
  that exists but cannot be re-opened (`PermissionDenied`: "still
  exists but could not be re-opened to re-check the pin (os error N)"),
  always carrying the real OS error instead of labelling an access
  denial a disappearance.
- New non-ignored test `verify_reports_a_vanished_path_and_a_denied_reopen_distinctly`
  proves both branches: delete → `NotFound` + "os error 2"; denied
  re-open → `PermissionDenied` + "os error 5" (the embedded,
  locale-independent OS error code; round-2 R2-2 replaced the
  English-only "Access is denied" assertion), and never the
  "disappeared" wording. The denied state is built with an explicit
  deny ACE for `Everyone` after `/inheritance:r` (canonical
  deny-before-allow, so it holds regardless of the ambient temp ACL —
  see the CI run `52321245915` follow-up), and an independent
  `FILE_READ_ATTRIBUTES` probe asserts the caller is denied before
  `verify` is trusted to observe the same.
- New admin-only test
  `final_dacl_is_exactly_system_and_administrators_and_every_step_stays_reopenable`
  runs the four steps with a pin re-check after *each one* (every
  intermediate state must stay re-openable for the pin check) and then
  asserts the exact final state — owner `S-1-5-32-544`, exactly two
  explicit allow ACEs (`S-1-5-18` and `S-1-5-32-544`), no inherited
  entries — for both the manual sequence and the real
  `apply_private_dacl` entry point.

## Round-2 follow-up: review findings → commits → regression tests

The second-opinion review approved the CI-fix commits (`b582366` +
`9b34f8e`) with notes but kept `m2` at REQUEST CHANGES: round-1's HIGH
(by-name `icacls` spawn, detect-after-use) and MEDIUM (orphan
reconciliation race) were untouched, and it added findings R2-1…R2-5.
All are addressed below; nothing has been pushed pending a follow-up
review pass of these commits.

| Finding | Commit | Regression tests |
|---------|--------|------------------|
| Window-safety invariant enforced in code; R2-1 doc scope | `ed538ad` | `provisioning_fails_closed_when_the_parent_is_not_private` (new); `provisioning_repairs_a_permissive_existing_child`, `provisioning_clears_explicit_and_inherited_aces` (setup only: now framed with the data dir as root — one argument each, all assertions kept) |
| MEDIUM: orphan reconciliation vs the publish window | `1e335ee` | `open_keeps_fresh_objects_of_a_concurrent_capture` (new); `open_removes_orphan_objects_from_a_crashed_capture` (fixtures aged past the grace period, assertions unchanged) |
| HIGH: `icacls` target TOCTOU — swap prevented, not just detected | `2966adc` | `the_mutation_pin_blocks_a_swap_but_still_lets_the_child_open` (new) |
| R2-2 (locale-dependent assert), R2-3 (ACE mask), R2-4 (`# Errors`/`NotFound`), R2-5 ("excluded from CI" contradiction) | this doc commit + `2966adc` (R2-4) | strengthened `verify_reports_a_vanished_path_and_a_denied_reopen_distinctly` (asserts `os error 5`, not the English message) and `assert_final_private_state` (asserts `FILE_ALL_ACCESS` `0x1F01FF` on both ACEs) |

Details:

- **`ed538ad`** — `apply_private_dacl` now *refuses*, before any
  `icacls` step, when an allowed root is given, the path is not that
  root, and the parent fails `verify_private_path`: the error names the
  parent and says it must be provisioned first. Invariant 1 of the
  window-safety doc is scoped to match (children enforced in code; the
  root bootstraps, its window inherited from the directory above —
  empty on first provisioning, a populated root with already-private
  children on later runs — R2-1/R3-1). The two amended
  tests pass `&root` (one argument each) so they still exercise child
  provisioning; their old permissive-parent premise moved to the new
  fail-closed test, whose asserted refusal error can only be produced
  before any step runs — that is what proves `icacls` never ran (the
  child-state assertion alone would not: an unprivileged partial run
  also ends non-private at `/setowner`) — and the test therefore needs
  no elevation.
- **`1e335ee`** — reconciliation deletes only files whose last write is
  older than 15 minutes (`ORPHAN_GRACE_PERIOD`): a concurrent `open`
  can no longer mistake a live capture's `.tmp`, or its publish-window
  `.bin` (renamed durably before `insert_item`), for crash leftovers —
  the interleaving that could delete the only copy of the evidence
  before the capture removed the original. A file whose age cannot be
  read is kept (an inert leftover is harmless; a deleted live object is
  not). Crash orphans are still removed by the first open after the
  grace period.
- **`2966adc`** — `PinnedPath::open_for_mutation` pins the target with
  `FILE_READ_DATA` and *without* `FILE_SHARE_DELETE`; while the pin is
  held Windows refuses the delete-desired open that a rename or replace
  of the path needs, so the root cannot be moved aside underneath the
  `icacls` child (round-1's exact attack), and a handle that already
  holds delete access makes the pin itself fail — fail closed, never
  pinned next to a mover. Both halves are load-bearing: without
  `FILE_SHARE_DELETE` nothing is refused, and without `FILE_READ_DATA`
  the delete-share accounting ignores the handle entirely — a
  zero-access or control-only pin blocks no renames at all (established
  empirically before writing the fix). `apply_private_dacl` and
  `reset_path_acl` take the new pin; `PinnedPath::open` (capture,
  restore) is unchanged. The window-safety doc now claims *prevention*
  with the mechanism spelled out and names the one accepted residual: a
  reparse point written in place onto the pinned directory inside the
  spawn window needs write access to that directory and is caught after
  the fact by the caller's final `reject_redirected_path`; closing it
  completely would need the handle-based application ADR-021 avoids.
  This supersedes the earlier "fails the call instead of silently
  mutating the junction's target" wording (and `f987a10`'s "cannot
  redirect" claim), which described detect-after-use, not prevention.

## CI run 52321245915 follow-up (push of `bde6fef..63f0f1c`)

Job-by-job:

| Job | Result |
|-----|--------|
| MSRV (Rust 1.95) | ✅ success |
| Fuzz smoke (Ubuntu, nightly) | ✅ success |
| Build and test (Windows, MSVC) | ❌ failure — one test in `Run tests`; the `--ignored` step never ran (the step before it failed), so the 8 admin-only tests still await their first CI run |

The single failure was
`win32::tests::verify_reports_a_vanished_path_and_a_denied_reopen_distinctly`
(`win32.rs:2457`, the `expect_err` of case 2): on the runner the
"denied" re-open **succeeded**, so `verify` returned `Ok(())` and the
panic printed the success value (`: ()`). This test passes locally.

Root cause: case 2 relied on `/inheritance:r` alone to leave a DACL
that denies the caller. That holds when the fresh directory carries
only inherited ACEs (this machine), but on the runner the directory
can keep **explicit allow ACEs from the ambient temp layout** after
inheritance removal — the same runner had already proven (run
`52252367752`) that a *truly* empty DACL does deny a desired-0
re-open, so the difference is leftover allows, not a check bypass.
The test therefore asserted an environment-dependent state. How a
freshly created directory acquired *explicit* ACEs on the runner was
not identified (creation-time ACEs are inheritance-flagged and
`/inheritance:r` strips those); the fix does not depend on the
mechanism — any explicit allow loses to the later explicit deny, and
states without an allow already deny (R4-1).

Fix (in the commit carrying this section):

- After `/inheritance:r`, apply an explicit deny ACE for `Everyone`
  (`/deny *S-1-1-0:F`). Canonical ACE order evaluates explicit denies
  before *any* allow, so the denial holds whatever the ambient layout
  leaves behind (and even if propagation adds allows afterwards).
- An independent probe (`FILE_READ_ATTRIBUTES`, backup semantics)
  asserts the caller is denied with `os error 5` **before** `verify`
  is called — if an environment ever defeats the ACL edit again, the
  failure lands on this probe with a self-explanatory message instead
  of inside `verify`.
- Cleanup drops the deny first (`/remove:d *S-1-1-0` then
  `/grant:r *S-1-1-0:(OI)(CI)F`), relying on the owner's implicit
  `WRITE_DAC` (the same mechanism the original cleanup already used
  against an empty DACL).

Local validation: `cargo fmt --all --check` exit 0;
`cargo clippy --workspace --all-targets -- -D warnings` exit 0;
`cargo test --workspace` exit 0 — **403 passed, 0 failed**; the
reworked test passes locally.

## CI run 52434913153 follow-up (push of `63f0f1c..2ee180d`)

Job-by-job:

| Job | Result |
|-----|--------|
| MSRV (Rust 1.95) | ✅ success |
| Fuzz smoke (Ubuntu, nightly) | ❌ failure — **upstream**, not this repository (see below) |
| Build and test (Windows, MSVC) | ❌ failure — `Run tests` ✅ (the `2ee180d` fix held); the `--ignored` step ran **for the first time** and 3 of its tests failed (root causes A and B below) |

**Fuzz smoke — floating-nightly drift in a dependency.** `asn1-rs
0.7.2` fails to compile with `E0308` ("`if` and `else` have
incompatible types", `oid.rs:258`). The identical crate version
compiled green on run `52321245915` with `nightly-2026-12-28`
(`rustc 1.103.0-nightly, 69d1f356e`) and broke one day later on run
`52434913153` with `nightly-2026-12-29` (`543beefeb`) — both toolchain
identities read from the run logs and cross-checked against the
manifests' `git_commit_hash`; the fuzz job re-resolves its own
lock (it has none committed, ~354 packages) on every run, and
`63f0f1c..2ee180d` changed no `fuzz/` file and no lockfile — the
toolchain moved underneath a transitive dependency this repository
does not control. Fix: the job is pinned to the exact toolchain that
last built it green (`nightly-2026-12-28` in `ci.yml`); the check itself is
unchanged and the pin must be bumped deliberately.

**Windows `--ignored` step — first-ever elevated run.** From the log:
11 tests across the three binaries, **8 passed, 3 failed**. All 4
`win32` admin tests passed, including
`final_dacl_is_exactly_system_and_administrators_and_every_step_stays_reopenable`
(the first time the four-step pin re-check sequence ever ran on the
runner); of the 8 admin-only tests, 5 passed
(`provisioning_clears_explicit_and_inherited_aces`,
`provisioning_repairs_a_permissive_existing_child`,
`private_administrator_directory_is_accepted`,
`read_only_ace_on_a_private_directory_is_rejected`,
`administrator_account_ace_is_rejected_on_purpose`) and 3 failed:

1. `tests::privileged_runs_accept_detection_sources_in_a_protected_location`
   — panicked at `main.rs:3010` ("make the file private: … `os error 5`").
2. `tests::scan_cache_refuses_a_user_owned_database` — panicked at
   `main.rs:3621` ("private DACL for the database: … `os error 5`").
3. `tests::audit_verify_refuses_a_user_owned_audit_directory` — panicked
   at `main.rs:3648` with the success value (`: ()`).

**Root cause A (failures 1 and 2 — a real production defect):**
`apply_private_dacl` granted `*S-1-5-18:(OI)(CI)F` and
`*S-1-5-32-544:(OI)(CI)F` regardless of target kind. `(OI)(CI)` ACEs
apply to a directory and its children — a *file* granted only those
flags gets no access to itself, so once `/inheritance:r` strips the
inherited ACEs its effective DACL is empty and the pin's own re-check
fails with `os error 5` (both failures are files: `signatures.db`,
`aegis-state.db`). Fix (production code, not a test change): the grant
step is chosen by target kind — files get the plain full-control grant
(`*S-1-5-18:F`, `*S-1-5-32-544:F`), directories keep `(OI)(CI)F` so
children inherit. The final state is identical for both kinds (owner
`S-1-5-32-544`, exactly the two explicit full-control ACEs —
`assert_final_private_state` asserts the mask either way), so no
assertion changed. Regression: new admin-only test
`a_private_dacl_on_a_file_stays_reopenable_and_exact` fails before the
fix inside `apply_private_dacl` with `os error 5`.

**Root cause B (failure 3 — a false test premise, no production
defect):** the test's premise "created after provisioning … keeps the
creating user as owner" is false on an elevated runner: Windows stamps
a new object with the token's default owner, and for a member of the
Administrators group that owner is the *group*
(`BUILTIN\Administrators`), not the user (Microsoft, "How Owners Are
Assigned and Changed"). The planted directory therefore verified as
private and `run_audit_verify` correctly returned `Ok(())` — while a
standard user's plant (the real threat model) carries an untrusted
token-owner SID and is still refused. Fix (test setup only): plant the
foreign owner explicitly (`/setowner *S-1-5-32-545`, the same
`plant_icacls` its sibling `scan_cache_refuses_a_user_owned_database`
already uses) and assert the premise with
`verify_private_path(...).expect_err(...)` so it cannot drift silently
again; the production assertions (`expect_err` + "still not private",
walk → verify fails → reset-only repair cannot change the owner →
`Err 1931`) are unchanged. `provisioning_repairs_a_permissive_existing_child`
passes because it provisions its target directly (`restrict_directory_acl`
→ `apply_private_dacl` sets the owner), not via the walk's reset-only
repair.

**Doc findings folded into this pass** (round 3/round 4, non-blocking):
R3-1 (root-window wording scoped to first provisioning vs re-provisioning,
`win32.rs` invariant + both mentions here), R3-2 (the fail-closed test's
"icacls never ran" is proven by the asserted pre-step refusal, not by the
child state), R3-3 (`reset_path_acl` documents why it needs no
parent-private precondition), R3-4 (the orphan grace period is a
wall-clock heuristic; a >15-min stalled capture fails honestly with the
original retained — `store.rs` doc), R4-1 (the explicit-ACE provenance
caveat above).

**Local validation** (this machine, no elevation):
`cargo fmt --all -- --check` exit 0; `cargo clippy --workspace
--all-targets --locked -- -D warnings` exit 0; `cargo test
--workspace --locked` exit 0 — **403 passed, 0 failed** (the new
admin test is `#[ignore]`d, so the non-ignored count is unchanged;
the `aegis-common` suite now reports 5 ignored instead of 4). The new
file-grant test without elevation fails only at the elevated
`/setowner` step ("This security ID may not be assigned as the
owner") — `/reset` and the plain-`F` grant already complete under the
mutation pin with every pin re-check passing — and
`audit_verify_refuses_a_user_owned_audit_directory` without elevation
fails at the initial `ensure_private_directory` (`/setowner`), before
the new plant; both are the expected-without-elevation results of the
other admin tests. Their fail-before/pass-after proof is the elevated
CI `--ignored` step: fail-before observed on run `52434913153` at
`main.rs:3010`/`:3621` (the same `apply_private_dacl`-on-a-file path)
and `:3648` (the unplanted premise).

## CI run 52670489850 (push of `2ee180d..53e9e17`) — all green

Job-by-job:

| Job | Result |
|-----|--------|
| MSRV (Rust 1.95) | ✅ success (1m58s) |
| Fuzz smoke (Ubuntu, nightly) | ✅ success (6m48s) — the `nightly-2026-12-28` pin reproduces the last green toolchain, so asn1-rs 0.7.2 builds again (only a cosmetic `actions/cache@v4` Node-20 deprecation annotation remains) |
| Build and test (Windows, MSVC) | ✅ success (8m26s) — fmt ✓, clippy `-D warnings` ✓, `Run tests` ✓, **`Run ignored filesystem tests` green for the first time ever** ✓, `Build workspace` ✓ |

The `--ignored` step ran 24 tests: **24 passed, 0 failed**. All 8
admin-only tests passed, named from the log:

1. `tests::privileged_runs_accept_detection_sources_in_a_protected_location`
2. `tests::audit_verify_refuses_a_user_owned_audit_directory`
3. `tests::scan_cache_refuses_a_user_owned_database`
4. `tests::provisioning_clears_explicit_and_inherited_aces`
5. `tests::provisioning_repairs_a_permissive_existing_child`
6. `win32::tests::private_administrator_directory_is_accepted`
7. `win32::tests::read_only_ace_on_a_private_directory_is_rejected`
8. `win32::tests::administrator_account_ace_is_rejected_on_purpose`

plus `win32::tests::a_private_dacl_on_a_file_stays_reopenable_and_exact`
(the new regression test, first elevated run — root cause A's
fail-before/pass-after proof),
`win32::tests::final_dacl_is_exactly_system_and_administrators_and_every_step_stays_reopenable`,
`symlink_in_an_ancestor_is_rejected`,
`scan_of_an_excluded_symlink_root_is_incomplete` and the 12
scan/walk ignored tests. This closes every CI failure recorded above.

## Verification runs

All outputs below are from this machine (Windows, stable 1.100.1,
`x86_64-pc-windows-gnu`), captured after the group-5 restore:

- `cargo fmt --all --check` → **exit 0** (no diff).
- `cargo check --workspace` → **exit 0**, `Finished dev profile ... in 4m 01s`.
- `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**
  (`Finished dev profile [unoptimized + debuginfo] target(s) in 1m 04s`).
- `cargo test --workspace` → **exit 0**: 30 suites, **399 passed, 0 failed**
  (log: `final-test2.log`).
- `cargo test --workspace --no-fail-fast -- --ignored` → **exit 101**:
  14 passed, 8 failed — all 8 are the admin-only tests listed above
  (log: `ignored-tests.log`). Expected without elevation.
- `cargo build --workspace` → **exit 0**, `Finished dev profile ... in 4m 01s`.
- `cargo build --release --workspace` → **exit 0**,
  `Finished release profile [optimized] target(s) in 17m 15s`.

### After the CI follow-up fix (reorder + verify error split + two new tests)

- `cargo fmt --all --check` → **exit 0** (no diff).
- `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**
  (`Finished dev profile ... in 39.93s`).
- `cargo test --workspace` → **exit 0**: 30 suites, **400 passed, 0
  failed** (log: `fix-test3.log`); the new
  `verify_reports_a_vanished_path_and_a_denied_reopen_distinctly` passes
  both branches.
- `cargo test -p aegis-common --lib -- --ignored final_dacl_is_exactly…`
  without elevation → fails only at step 2 (`/setowner`: "must succeed
  when elevated"); steps `/reset` and `/grant:r` complete with their
  pin re-checks passing (log: `ignored-new-test.log`). Expected: the
  test is admin-only and runs on the elevated CI runner.

### After the round-2 follow-up (enforcement + grace period + mutation pin + nits)

- `cargo fmt --all --check` → **exit 0** (no diff).
- `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**.
- `cargo test --workspace` → **exit 0**: **403 passed, 0 failed**
  (401 after the enforcement commit, plus the two new tests
  `open_keeps_fresh_objects_of_a_concurrent_capture` and
  `the_mutation_pin_blocks_a_swap_but_still_lets_the_child_open`).
- `cargo test -p aegis-common --lib -- --ignored
  private_administrator_directory_is_accepted` **without elevation** →
  fails only at the elevated `/setowner` step ("This security ID may
  not be assigned as the owner"); `/reset` and `/grant:r` complete
  under the new mutation pin with every pin re-check passing — the
  production pin → reject → spawn → verify path works against the real
  `icacls` for everything an unelevated process can do. The
  elevated-only steps and the admin suite get their first full run in
  CI's `--ignored` step, as before.
