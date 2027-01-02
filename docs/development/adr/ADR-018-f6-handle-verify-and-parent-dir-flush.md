# ADR-018: F6 handle-verified read + atomic write and parent-dir flush

## Status
Accepted (M3 slice 2 PR1 / F6 hardening)

## Context
The previous F6 implementation had a TOCTOU / identity gap:
- `read_verified_private_file` opened a path with `std::fs::File::open`, then called `final_path()` and a path-based `verify_private_path(&final_path)` before reading. Verification was not bound to the same handle identity for reparse/hard-link/owner/DACL properties, and the open did not refuse a reparse point at open time.
- `write_private_file_atomic` used a predictable `*.json.tmp` name, `create(true).truncate(true)`, no handle verification of the temp before rename, and a path-based post-rename `verify_private_path(path)`.
- Parent-directory fsync was attempted as `if let Ok(dir) = File::open(...) { let _ = dir.sync_all(); }`, which silently swallowed errors and implied durability it could not guarantee.
- Containment used `Path::starts_with` on canonicalized paths, which is case-sensitive in Rust and not the intended Windows component-containment check.
- `load_persisted_crash_state` used `path.exists()`, so a broken symlink/reparse point could be treated as "missing" and replaced with a fresh default state instead of failing closed.

## Decision
1. **Handle-based verification.** Add `verify_private_handle(&File)` in `crates/aegis-common/src/win32.rs` (the ADR-016 unsafe allowlisted module). It verifies the *open handle* via `GetFileInformationByHandle` (refuse `FILE_ATTRIBUTE_REPARSE_POINT`, refuse directory / non-regular file, refuse `nNumberOfLinks > 1`) and `GetSecurityInfo` (require trusted owner SID: SYSTEM or BUILTIN\Administrators; require DACL to satisfy the existing `verify_dacl` allowlist). The security descriptor is freed with `LocalFree` on every exit path.
2. **Handle-verified open for reads.** `open_verified_private_file(path)` opens with `CreateFileW` (`FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL`, share `FILE_SHARE_READ` only, `OPEN_EXISTING`, `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN`), wraps the handle immediately, then runs `verify_private_handle` before returning. `FILE_SHARE_READ` only prevents concurrent writers/deleters/renamers while the verified handle is held; reads are performed from that same handle.
3. **Handle-verified atomic write.** `write_private_file_atomic(path, bytes)` rejects relative/missing-parent/missing-name paths, creates a cryptographically random temp name in the same directory (`.aegis-{stem}-{16-random-bytes-hex}.tmp`, `rand::rng()`), opens it with `CreateFileW` (`FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL`, share `0`, `CREATE_NEW`, `FILE_FLAG_OPEN_REPARSE_POINT`), verifies the temp handle before writing, writes + `sync_all()`, drops the temp handle, renames with `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, then reopens + verifies the replaced target with `open_verified_private_file` and returns that verified handle. On any error after temp creation the temp is best-effort removed and the original error is returned.
4. **No silent parent-directory flush.** On Windows NTFS, `FlushFileBuffers` on a directory handle is not generally guaranteed to succeed across filesystems/configurations and can fail with access/handle errors. The implementation does **not** open+sync the parent directory and does **not** silently swallow such an error. It relies on `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` to flush rename metadata synchronously. Residual risk: a power-loss window may still exist for directory-entry durability on some filesystems/configurations; this is recorded honestly rather than hidden by a best-effort no-op.
5. **Case-insensitive containment.** Service-host containment checks use `aegis_quarantine::path_is_within` (case-insensitive component containment) instead of `Path::starts_with`.
6. **Fail-closed missing-state probe.** `load_persisted_crash_state` uses `symlink_metadata` and treats only `NotFound` as "missing" (after verifying the data dir). Any other metadata error, and any existing reparse/broken-symlink object, fails closed.

## Consequences
- Reads and post-rename verification are bound to the verified handle identity/ACL, closing the verify-then-read path swap gap for the checked properties.
- `FILE_SHARE_READ`-only reads prevent concurrent replacement while the handle is held; callers must keep the handle alive for the duration of the read.
- The random `CREATE_NEW` temp name avoids predictable temp-file planting and refuses pre-existing targets.
- Atomic-write callers still verify data-dir trust and containment in `host.rs` (defense in depth) before calling the win32 helper and after reopening the replaced file.
- Residual risk: power loss can still affect directory-entry durability on some filesystem/configurations because parent-dir flush is intentionally not faked; `MOVEFILE_WRITE_THROUGH` reduces but does not universally eliminate this class of risk.
