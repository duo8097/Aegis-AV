# Follow-ups (low-severity, from the round-5 final review of PR #1)

Source: `REVIEW-M2-FINAL.md` §4 (final full-PR review of `m2` vs `main`,
head `282d77f`). All three are **LOW** severity, explicitly non-blocking:
the review verdict was *MERGE AFTER MINOR FOLLOW-UPS*, and none of them
invalidates any fix in this PR. They are recorded here (not fixed in this
PR) so they can be scheduled deliberately.

## F-1 (LOW): `create_dir_all` TOCTOU window in private-directory creation

- **Where:** `apps/aegis-cli/src/main.rs:1676-1678`
  (`ensure_private_directory` → `std::fs::create_dir_all`).
- **What:** The containment/redirect checks now *bracket* the create:
  `reject_redirected_path` runs before it (`main.rs:1676`) and the
  private-state re-checks run after it (`main.rs:1689`, `:1719`), so a
  junction swapped into an ancestor is detected and fails closed. A
  residual window remains: a swap in the interval between the pre-check
  and `create_dir_all` itself could create directories *through* a
  junction before the post-check fires.
- **Why it is non-blocking:** it requires write access to an ancestor of
  a privileged-run data directory (normally `%PROGRAMDATA%\Aegis`, which
  is not user-writable), and no data from the created tree is trusted
  without the subsequent verify — the worst case is directories created
  outside the root plus an honest failure.
- **Suggested fix:** create the tree open-by-handle (open each level
  against a parent handle instead of by path), or re-verify every created
  level in the post-check instead of only the leaf.

## F-2 (LOW): no integration test pins the first-run fail-closed path

- **Where:** `apps/aegis-cli/tests/` (absence of a test; the behavior
  lives in the privileged-source checks around
  `apps/aegis-cli/src/main.rs:2341`, `:2387`).
- **What:** No integration test exercises a *first run* of a privileged
  command whose signature database (or other privileged source) is not
  in a protected location. The behavior was manually proven during the
  review (a live probe failed closed on the signature-DB DACL with exit
  code 1 and created nothing), but nothing pins it against regression.
- **Suggested fix:** an integration test that runs the binary's first
  run/scan path against a user-owned signature-database location and
  asserts exit code `1`, the refusal message, and that no state or
  quarantine files were created.

## F-3 (LOW): `digest_recheck_failed` classification matches on message text

- **Where:** `crates/aegis-scanner/src/engine.rs:83-86`.
- **What:** The direction of this check is fail-closed and tested
  (`engine.rs:445-470`: failing/panicking/empty re-checks are treated as
  `failed`, never as an expected skip). The remaining weakness is that
  the classification matches on **error-message substrings**
  (`max_analysis_size`): a real, unrelated error whose message happened
  to contain that literal would be misfiled as an expected skip instead
  of a failed re-check.
- **Suggested fix:** replace message matching with a typed error variant
  (e.g. `Error::DigestRecheckTooLarge { .. }` produced only by the
  size-limit branch) and match on the variant.
