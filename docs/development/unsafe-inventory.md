# Unsafe Inventory (M3)

All `unsafe` code is confined to ADR-016 allowlisted modules:
- `crates/aegis-common/src/win32.rs` (pre-existing M0-M2)
- `crates/aegis-common/src/win32_pipe.rs` (M3 named-pipe transport, ADR-016 extension)
- `crates/aegis-common/src/win32_service.rs` (M3 SCM host glue, ADR-016 extension)
- `crates/aegis-common/src/win32_watch.rs` (M3 ReadDirectoryChangesW watcher backend, ADR-016 extension)

Workspace lint remains `unsafe_code = "deny"`; these modules carry explicit `#![allow(unsafe_code)]`.

## M3 additions (review focus, function-name based)

Line numbers drift; this inventory is keyed by function/module. `scripts/check_unsafe_inventory.py` enforces allowlist + inventory presence.

### win32_pipe.rs
- `create_pipe_server_instance` / `PipeServer::drop` — CreateNamedPipeW/ConnectNamedPipe/CloseHandle/LocalFree/GetLastError/OwnedHandle::from_raw_handle; SAFETY: NUL-terminated wide name, valid SA/SD lifetime, handles checked, ownership transferred once.
- `connect_pipe` / `flush_pipe` / `disconnect_pipe` — ConnectNamedPipe/FlushFileBuffers/DisconnectNamedPipe on valid server handle.
- `read_pipe_frame` / `write_pipe_frame` / `duplicate_handle` — DuplicateHandle + File::from_raw_handle; SAFETY: duplicated handle owned separately, original not closed.
- `read_frame_with_timeout` (server.rs uses cancel/disconnect) / `cancel_pipe_io` / `read_pipe_frame_from_handle` — ReadFile/CancelIoEx on raw/duplicated handles; SAFETY: bounded read, handle duplicated where needed.
- `pipe_client_identity` / `check_sid` / `RevertImpersonationGuard` / `impersonate_named_pipe_client` / `revert_to_self` — ImpersonateNamedPipeClient/OpenThreadToken/GetNamedPipeClientProcessId/AllocateAndInitializeSid/CheckTokenMembership/EqualSid/RevertToSelf; SAFETY: handles checked/closed, impersonation reverted by RAII guard on all paths, no FS action while impersonated.
- `create_restricted_non_admin_current_process_token` / `wait_named_pipe` — GetCurrentProcess/OpenProcessToken/GetTokenInformation/CreateRestrictedToken/WaitNamedPipeW; SAFETY: buffers sized, handles closed, token ownership transferred once.
- Tests module — ImpersonateSelf/OpenThreadToken/RevertToSelf test-only.

### win32_service.rs
- `ctrl_handler` / `service_main` — SCM handler + SetServiceStatus/RegisterServiceCtrlHandlerExW; SAFETY: atomics/OnceLock only, POD status structs, NUL-terminated name.
- `run_service_dispatcher` / `report_stopped` — StartServiceCtrlDispatcherW/SetServiceStatus; SAFETY: valid table pointers for call duration.
- `sddl_dacl_has_unprivileged_allow_ace` — ConvertStringSecurityDescriptorToSecurityDescriptorW/GetSecurityDescriptorDacl/LocalFree; delegates to `crate::win32::platform::verify_dacl` (M2 allowlist policy). SAFETY: SD freed, DACL pointer validated.

### win32_watch.rs
- `DirWatcher::open` - CreateFileW/CreateEventW/OwnedHandle::from_raw_handle; SAFETY: handles checked, ownership transferred once.
- `DirWatcher::poll` - ReadDirectoryChangesW/WaitForSingleObject/GetOverlappedResult/CancelIoEx/ResetEvent; SAFETY: OVERLAPPED+buffer live for async call, timeout cancels and drains before return.
- `parse_notify` - read_unaligned for FILE_NOTIFY_INFORMATION fields; SAFETY: bounds checked, no unaligned references, malformed/overflow returns Overflow.

### win32.rs (M3 F6 handle-verified read/write, ADR-018)
- `verify_private_handle` - GetFileInformationByHandle + GetSecurityInfo(SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION) + LocalFree; SAFETY: `file` owns a valid handle, `BY_HANDLE_FILE_INFORMATION` is zeroed POD out-param, GetSecurityInfo out-params are valid and `descriptor` is freed exactly once on every exit path after pointers into it are no longer used; refuses reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`), directory (`FILE_ATTRIBUTE_DIRECTORY`), hard links (`nNumberOfLinks > 1`), null/untrusted owner SID, and any DACL not accepted by existing `verify_dacl` allowlist (SYSTEM/BUILTIN\Administrators only, no null/empty/unknown ACEs).
- `open_verified_private_file` - CreateFileW(OPEN_EXISTING, FILE_READ_DATA|FILE_READ_ATTRIBUTES|READ_CONTROL, FILE_SHARE_READ only, FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN) + File::from_raw_handle + `verify_private_handle`; SAFETY: NUL-terminated wide path lives for call, handle checked against INVALID_HANDLE_VALUE, ownership transferred to File once, verification runs on the same handle before return (reparse opened as itself and refused).
- `write_private_file_atomic` - CreateFileW(CREATE_NEW, FILE_WRITE_DATA|FILE_READ_ATTRIBUTES|READ_CONTROL, share 0, FILE_FLAG_OPEN_REPARSE_POINT) + File::from_raw_handle + `verify_private_handle` + MoveFileExW(MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH) + `open_verified_private_file` post-rename; SAFETY: NUL-terminated wide paths live for calls, temp handle checked/owned once, CREATE_NEW prevents truncating planted target, share 0 keeps temp exclusive, handle verification occurs before any write/rename, temp is best-effort removed on any error after creation, MoveFileExW uses live NUL-terminated buffers and errors are propagated (no silent parent-dir flush).

## Pre-existing win32.rs unsafe inventory (M0-M2, unchanged by M3 except module export)

Every `unsafe` occurrence in `crates/aegis-common/src/win32.rs` is listed below (line: source). Reasons/SAFETY comments are the in-source `// SAFETY:` / `/// # Safety` / invariant comments adjacent to these lines.

- `crates/aegis-common/src/win32.rs:3: //! This is the **only** module in the workspace allowed to contain `unsafe``
- `crates/aegis-common/src/win32.rs:5: //! invariants; every other crate keeps `unsafe_code = "deny"`.`
- `crates/aegis-common/src/win32.rs:225: let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };`
- `crates/aegis-common/src/win32.rs:233: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:244: unsafe {`
- `crates/aegis-common/src/win32.rs:255: query: unsafe extern "system" fn(*mut u16, u32) -> u32,`
- `crates/aegis-common/src/win32.rs:262: let written = unsafe { query(buffer.as_mut_ptr(), capacity as u32) };`
- `crates/aegis-common/src/win32.rs:401: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:419: unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };`
- `crates/aegis-common/src/win32.rs:421: unsafe {`
- `crates/aegis-common/src/win32.rs:445: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:463: unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };`
- `crates/aegis-common/src/win32.rs:465: unsafe {`
- `crates/aegis-common/src/win32.rs:486: let handle = unsafe {`
- `crates/aegis-common/src/win32.rs:501: Ok(unsafe { File::from_raw_handle(handle) })`
- `crates/aegis-common/src/win32.rs:514: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:542: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:561: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:595: let handle = unsafe {`
- `crates/aegis-common/src/win32.rs:611: let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };`
- `crates/aegis-common/src/win32.rs:613: let ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };`
- `crates/aegis-common/src/win32.rs:621: unsafe {`
- `crates/aegis-common/src/win32.rs:637: let needed = unsafe { GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0) };`
- `crates/aegis-common/src/win32.rs:643: let written = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), needed) };`
- `crates/aegis-common/src/win32.rs:662: unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), std::ptr::null_mut(), 0, 0) };`
- `crates/aegis-common/src/win32.rs:668: let written = unsafe {`
- `crates/aegis-common/src/win32.rs:871: let handle = unsafe {`
- `crates/aegis-common/src/win32.rs:886: let file = unsafe { File::from_raw_handle(handle) };`
- `crates/aegis-common/src/win32.rs:909: let handle = unsafe {`
- `crates/aegis-common/src/win32.rs:949: let file = unsafe { File::from_raw_handle(handle) };`
- `crates/aegis-common/src/win32.rs:980: let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };`
- `crates/aegis-common/src/win32.rs:982: let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };`
- `crates/aegis-common/src/win32.rs:1046: /// Returns `InvalidInput` for an unsafe target, the spawn error, or`
- `crates/aegis-common/src/win32.rs:1138: /// Returns `InvalidInput` for an unsafe target, the spawn error, or`
- `crates/aegis-common/src/win32.rs:1201: let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };`
- `crates/aegis-common/src/win32.rs:1203: let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };`
- `crates/aegis-common/src/win32.rs:1226: let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) };`
- `crates/aegis-common/src/win32.rs:1240: let mask = unsafe { GetLogicalDrives() };`
- `crates/aegis-common/src/win32.rs:1253: let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };`
- `crates/aegis-common/src/win32.rs:1280: let status = unsafe {`
- `crates/aegis-common/src/win32.rs:1325: let status = unsafe {`
- `crates/aegis-common/src/win32.rs:1372: let status = unsafe {`
- `crates/aegis-common/src/win32.rs:1409: let status = unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, KEY_READ, &raw mut handle) };`
- `crates/aegis-common/src/win32.rs:1418: unsafe {`
- `crates/aegis-common/src/win32.rs:1464: let status = unsafe {`
- `crates/aegis-common/src/win32.rs:1493: unsafe {`
- `crates/aegis-common/src/win32.rs:1514: unsafe fn ace_effect(ace: *const c_void, ace_type: u8) -> AceEffect {`
- `crates/aegis-common/src/win32.rs:1519: unsafe {`
- `crates/aegis-common/src/win32.rs:1559: let ace_count = unsafe { (*dacl).AceCount };`
- `crates/aegis-common/src/win32.rs:1570: let ok = unsafe { GetAce(dacl, index, &raw mut ace) };`
- `crates/aegis-common/src/win32.rs:1581: let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };`
- `crates/aegis-common/src/win32.rs:1583: match unsafe { ace_effect(ace, header.AceType) } {`
- `crates/aegis-common/src/win32.rs:1617: let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut text) };`
- `crates/aegis-common/src/win32.rs:1623: while unsafe { *text.add(len) } != 0 {`
- `crates/aegis-common/src/win32.rs:1627: let result = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });`
- `crates/aegis-common/src/win32.rs:1630: unsafe {`
- `crates/aegis-common/src/win32.rs:1651: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:1663: unsafe { windows_sys::Win32::Security::EqualSid(sid, buffer.as_mut_ptr().cast()) != 0 }`
- `crates/aegis-common/src/win32.rs:2001: let ok = unsafe {`
- `crates/aegis-common/src/win32.rs:2024: unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), total) };`
- `crates/aegis-common/src/win32.rs:2039: let bytes = unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), 8) };`
- `crates/aegis-common/src/win32.rs:2355: let status = unsafe {`
- `crates/aegis-common/src/win32.rs:2374: let ace_count = unsafe { (*dacl).AceCount };`
- `crates/aegis-common/src/win32.rs:2378: let ok = unsafe { GetAce(dacl, index, &raw mut ace) };`
- `crates/aegis-common/src/win32.rs:2383: unsafe { std::ptr::read_unaligned(ace.cast::<u8>().add(4).cast::<u32>()) };`
- `crates/aegis-common/src/win32.rs:2385: let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };`
- `crates/aegis-common/src/win32.rs:2390: sid_to_string(unsafe { ace.cast::<u8>().add(8).cast::<c_void>() })`
- `crates/aegis-common/src/win32.rs:2399: unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:49: let ok = unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:65: let handle = unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:77: unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:85: let last = unsafe { GetLastError() };`
- `crates/aegis-common/src/win32_pipe.rs:87: unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:95: let owned = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle as _) };`
- `crates/aegis-common/src/win32_pipe.rs:109: let ok = unsafe { ConnectNamedPipe(server.handle.as_raw_handle() as _, std::ptr::null_mut()) };`
- `crates/aegis-common/src/win32_pipe.rs:124: let ok = unsafe { DisconnectNamedPipe(server.handle.as_raw_handle() as _) };`
- `crates/aegis-common/src/win32_pipe.rs:134: let mut f = std::fs::File::from(unsafe { duplicate_handle(&server.handle)? });`
- `crates/aegis-common/src/win32_pipe.rs:155: let mut f = std::fs::File::from(unsafe { duplicate_handle(&server.handle)? });`
- `crates/aegis-common/src/win32_pipe.rs:162: unsafe fn duplicate_handle(`
- `crates/aegis-common/src/win32_pipe.rs:195: let ok = unsafe { GetNamedPipeClientProcessId(server.handle.as_raw_handle() as _, &mut pid) };`
- `crates/aegis-common/src/win32_pipe.rs:199: let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };`
- `crates/aegis-common/src/win32_pipe.rs:204: let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };`
- `crates/aegis-common/src/win32_pipe.rs:205: unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:212: unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:225: unsafe fn check_sid(`
- `crates/aegis-common/src/win32_pipe.rs:247: let is_system = unsafe { check_sid(token, 18, 0, 1)? };`
- `crates/aegis-common/src/win32_pipe.rs:248: let is_admin = unsafe { check_sid(token, 32, 544, 2)? };`
- `crates/aegis-common/src/win32_pipe.rs:280: let process = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };`
- `crates/aegis-common/src/win32_pipe.rs:281: let ok = unsafe {`
- `crates/aegis-common/src/win32_pipe.rs:295: let mut f = std::fs::File::from(unsafe { OwnedHandle::from_raw_handle(src as _) });`
- `crates/aegis-common/src/win32_service.rs:1: // ADR-016 extension: Windows SCM service host glue (unsafe Win32 FFI).`
- `crates/aegis-common/src/win32_service.rs:27: unsafe extern "system" fn ctrl_handler(`
- `crates/aegis-common/src/win32_service.rs:54: unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {`
- `crates/aegis-common/src/win32_service.rs:100: unsafe {`
- `crates/aegis-common/src/win32_service.rs:123: let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };`
