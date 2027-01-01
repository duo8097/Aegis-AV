# FOLLOWUPS-M3

Non-blocking items from `C:\Users\duo8097\AppData\Local\Temp\opencode\REVIEW-M3-SLICE1-RE.md` (second slice-1 review). No GitHub issues opened.

| Severity | File | Item | Proposed fix |
|---|---|---|---|
| Minor | `apps/aegis-service/src/ipc/server.rs` | 200ms post-response drain decodes/allocates a full framed message after successful response. | Do not decode a second frame; wait for disconnect/EOF with bounded small read/peek then disconnect. Add regression test that a second valid frame after response is not dispatched. |
| Minor/Major residual | `apps/aegis-service/src/host.rs`, `crates/aegis-common/src/win32.rs` | F6: path-verify-then-read TOCTOU; crash-state persist has no fsync. Config/crash-state are verified then read by path. | Open+verify+read same handle; fsync temp and directory after rename. Add Windows handle-based regression test. |
| Low | `apps/aegis-service/src/main.rs` | Safe mode exposes no diagnostics IPC endpoint. | Add minimal authenticated admin-only read-only status endpoint in safe mode; reject mutating ops. Add pipe test. |
| Low | `crates/aegis-common/src/win32.rs` | `ace_effect` reads ACE mask with unaligned pointer cast (`*ace.cast::<u8>().add(4).cast::<u32>()`). | Use `std::ptr::read_unaligned`; add layout/regression test. |
| Nit | `apps/aegis-service/src/ipc/server.rs` | `CallerIdentity.is_service`/`session_id` hard-coded (`false`, `0`). | Populate from token (session id/service SID) or remove fields until wired. |
| Nit | `docs/development/unsafe-inventory.md` / `scripts/check_unsafe_inventory.py` | Inventory/checker is token/presence based; stale names/comments possible; not proof of per-block SAFETY. | Keep function-name inventory synced; consider stronger check (unsafe-block count/anchor) without weakening fail-closed behavior. |

## Carried residual risks (already documented)
- F3: stalled-client disconnect-dependent unblock (CancelIoEx is best-effort for cross-thread sync ReadFile). See `docs/threat-model/ipc.md`.
- F6: path-based verify-then-read TOCTOU (above). See `docs/threat-model/ipc.md`.
- Remote SMB named-pipe client not tested in CI. See `docs/threat-model/ipc.md`.
- Watcher/scanner runtime not wired in slice 1 (real-time protection NOT active).
