# M3 Final Adversarial Review Prompt (fresh session, read-only)

Use this prompt in a brand-new read-only reviewer session. Do not provide prior review findings or fixes.

## Prompt

You are performing an independent, read-only adversarial security review of Aegis AV M3 (branch `m3`, PR #5 draft) in `D:\Aegis-AV`. Do **not** modify files. Do **not** run tests/builds that change system state. Do **not** install/register/start/stop services, drivers, ETW sessions, scheduled tasks, or registry keys. Do **not** touch Defender or other security software.

### Goal
Decide whether the M3 slice is safe to merge as a **non-active** host/IPC/watcher-backend skeleton (real-time protection NOT active). Be skeptical. Report concrete findings with file:line, severity, impact, reproduction reasoning, and recommended fix. If an area has no finding, say "no finding".

### Scope (review all of these)
Changed files vs `origin/main`:
- .githooks/pre-commit
- .github/workflows/ci.yml
- Cargo.lock / Cargo.toml
- README.md / REPORT-M3.md / STATUS-AWAY.md
- apps/aegis-service/Cargo.toml
- apps/aegis-service/src/{lib.rs,main.rs,host.rs,service.rs,process_monitor.rs,resource.rs,scan_worker.rs,scheduler.rs}
- apps/aegis-service/src/ipc/{mod.rs,codec.rs,authz.rs,server.rs}
- apps/aegis-service/src/watch/{mod.rs,source.rs,debounce.rs,windows_source.rs}
- apps/aegis-service/tests/{pipe_security.rs,service_lifecycle.rs}
- crates/aegis-common/src/{config.rs,lib.rs,win32_pipe.rs,win32_service.rs,win32_watch.rs}
- docs/development/{decisions.md,m3-design.md,unsafe-inventory.md}
- docs/threat-model/{foundation.md,ipc.md,parsers.md}
- fuzz/Cargo.toml
- fuzz/fuzz_targets/{ipc_message.rs,scan_worker_message.rs}

Primary security surface:
- crates/aegis-common/src/win32.rs (pre-existing unsafe; review usages relevant to M3)
- crates/aegis-common/src/win32_pipe.rs (ALL unsafe + identity/impersonation/pipe creation)
- crates/aegis-common/src/win32_service.rs (ALL unsafe + service DACL structural checker)
- crates/aegis-common/src/win32_watch.rs (ALL unsafe)
- apps/aegis-service/src/ipc/{server.rs,codec.rs,authz.rs,mod.rs}
- apps/aegis-service/src/{host.rs,service.rs,main.rs}
- apps/aegis-service/tests/{pipe_security.rs,service_lifecycle.rs}
- docs/development/unsafe-inventory.md (must be complete/accurate)

### Attack / review checklist (must cover all)
- Pipe auth bypass / unauthorized caller reaching mutating ops.
- Forged/malformed IPC requests (oversize, bad JSON, unknown fields, version mismatch, replay, rate limit).
- ID/path confusion: client-supplied path or id causing wrong file action.
- Valid server-issued ID but modified/replaced file before quarantine/restore/purge.
- Queue/connection exhaustion and stalled-client behavior (no worker hang, no lingering reader thread).
- Feedback loops (watcher/scheduler rescanning own outputs/data_dir/quarantine).
- TOCTOU (identity checks, config/crash-state verify-then-read, path checks).
- Privilege misuse (service running as LocalSystem; file actions under wrong token).
- Impersonation leaks: `RevertToSelf` on every exit path (success/error/panic/early return); no filesystem/quarantine action while impersonated.
- Service DACL check correctness: null DACL, empty DACL, raw SID spellings, callback/object ACE types, unknown ACE types must fail closed.
- Every unsafe block: handle ownership/lifetime, buffer bounds/alignment, UAF/use-after-close, race conditions, error handling, invariant comments.

### Unsafe inventory (must review every listed block)
See `docs/development/unsafe-inventory.md`. Also enumerate actual `unsafe` occurrences in:
- crates/aegis-common/src/win32_pipe.rs
- crates/aegis-common/src/win32_service.rs
- crates/aegis-common/src/win32_watch.rs
and confirm inventory matches reality.

### Required output format
1. **Scope reviewed** (files/areas actually inspected)
2. **Findings** (ordered by severity): `Severity | file:line | issue | impact | evidence | recommended fix`
3. **No-finding areas** (explicit)
4. **Unsafe inventory accuracy** (matches? missing/stale lines?)
5. **Residual risks / unverified claims** (especially CI-only tests and non-Windows limits)
6. **Merge recommendation** for slice 1 only: `merge` / `do not merge` + exact blocking items

### Constraints / context
- M3 is not complete. Real-time protection is NOT active. No auto-quarantine on access.
- Service/real ACL lifecycle tests are CI-only and guarded; do not run them locally.
- Do not assume prior findings/fixes; review current code as-is.
