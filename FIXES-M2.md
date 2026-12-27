# REVIEW-M2 fixes (branch `m2`)

Status: complete. All five groups are committed locally on `m2` (not pushed);
every regression test below was verified to fail against the pre-fix code or a
neutered fix, as described per group.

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
  These require an elevated shell and are excluded from CI by `#[ignore]`;
  they were not attempted with elevation per instructions.
- Tests touch only test-created directories under the system temp dir; no
  real `%PROGRAMDATA%\Aegis`, registry, Defender or malware is involved.
- The working tree also contains **uncommitted build-optimization changes**
  (`.cargo/config.toml`, `Cargo.toml` profiles, sccache step in
  `.github/workflows/ci.yml`) from a separate task. They are deliberately
  **not** part of any fix commit.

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
