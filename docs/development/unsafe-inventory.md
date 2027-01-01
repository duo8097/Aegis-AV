# Unsafe Inventory (M3)

All `unsafe` code is confined to ADR-016 allowlisted modules:
- `crates/aegis-common/src/win32.rs` (pre-existing M0-M2)
- `crates/aegis-common/src/win32_pipe.rs` (M3 named-pipe transport, ADR-016 extension)
- `crates/aegis-common/src/win32_service.rs` (M3 SCM host glue, ADR-016 extension)
- `crates/aegis-common/src/win32_watch.rs` (M3 ReadDirectoryChangesW watcher backend, ADR-016 extension)

Workspace lint remains `unsafe_code = "deny"`; these modules carry explicit `#![allow(unsafe_code)]`.

## M3 additions (review focus)

### win32_pipe.rs (named pipe, ADR-016 extension)
| File:line | Reason | SAFETY / invariant |
|---|---|---|
| crates/aegis-common/src/win32_pipe.rs:60 | ConvertStringSecurityDescriptorToSecurityDescriptorW | Static valid SDDL; out SD is LocalFree'd on all paths. |
| crates/aegis-common/src/win32_pipe.rs:80 | CreateNamedPipeW | NUL-terminated wide name; SA points to valid SD for call; invalid handle checked. |
| crates/aegis-common/src/win32_pipe.rs:92 | LocalFree SD | SD non-null checked before free. |
| crates/aegis-common/src/win32_pipe.rs:100 | GetLastError | No pointers; reads thread-local error. |
| crates/aegis-common/src/win32_pipe.rs:107 | CloseHandle on create error | Handle is valid Win32 handle. |
| crates/aegis-common/src/win32_pipe.rs:115 | OwnedHandle::from_raw_handle | Live handle ownership transferred exactly once. |
| crates/aegis-common/src/win32_pipe.rs:129 | ConnectNamedPipe | Valid server handle; no overlapped. |
| crates/aegis-common/src/win32_pipe.rs:144 | FlushFileBuffers | Valid server handle. |
| crates/aegis-common/src/win32_pipe.rs:155 | DisconnectNamedPipe | Valid server handle. |
| crates/aegis-common/src/win32_pipe.rs:165,186 | DuplicateHandle wrapper for read/write File | Duplicated handle owned by File; original remains owned. |
| crates/aegis-common/src/win32_pipe.rs:193-227 | duplicate_handle (DuplicateHandle) | Source/dest handles checked; out handle returned owned. |
| crates/aegis-common/src/win32_pipe.rs:239,246,253,258 | GetNamedPipeClientProcessId / ImpersonateNamedPipeClient / OpenThreadToken / CloseHandle(token) | All handles checked; token closed on all paths; impersonation reverted by RAII guard. |
| crates/aegis-common/src/win32_pipe.rs:271-324 | check_sid / AllocateAndInitializeSid / CheckTokenMembership / FreeSid | SID params valid NT authority; SID freed on all paths. |
| crates/aegis-common/src/win32_pipe.rs:293-294 | check_sid calls (SYSTEM/Administrators) | Token handle borrowed, valid. |
| crates/aegis-common/src/win32_pipe.rs:327-370 | read_pipe_frame_from_handle DuplicateHandle/read | Raw handle duplicated into owned handle; no close of original; bounds checked before alloc. |
| crates/aegis-common/src/win32_pipe.rs:375 | CancelIoEx | Valid handle; used only for timeout cancellation. |
| crates/aegis-common/src/win32_pipe.rs:394,407,416,426,439,445 | restricted token creation (GetCurrentProcessToken/GetTokenInformation/CreateRestrictedToken/CloseHandle/from_raw_handle) | Handles checked; buffers sized by queried length; restricted token ownership transferred once. |
| crates/aegis-common/src/win32_pipe.rs:452,462 | ImpersonateLoggedOnUser / RevertToSelf | Token/impersonation state validated by caller; used in tests only. |
| crates/aegis-common/src/win32_pipe.rs:478 | WaitNamedPipeW | NUL-terminated wide name. |
| crates/aegis-common/src/win32_pipe.rs:496-565 | impersonation_guard_tests (ImpersonateSelf/OpenThreadToken/RevertToSelf) | Test-only; validates RAII revert on all exit paths. |

### win32_service.rs (SCM host, ADR-016 extension)
| File:line | Reason | SAFETY / invariant |
|---|---|---|
| crates/aegis-common/src/win32_service.rs:47-84 | ctrl_handler / SetServiceStatus | Handler touches only atomic/OnceLock state and Win32 status calls; no Rust aliasing. |
| crates/aegis-common/src/win32_service.rs:86-178 | service_main / RegisterServiceCtrlHandlerExW / SetServiceStatus | NUL-terminated name; handle checked; POD status structs. |
| crates/aegis-common/src/win32_service.rs:183-194 | StartServiceCtrlDispatcherW | Service table has NUL name/proc terminator; valid for call duration. |
| crates/aegis-common/src/win32_service.rs:197-266 | sddl_dacl_has_unprivileged_allow_ace / ConvertStringSecurityDescriptorToSecurityDescriptorW / GetSecurityDescriptorDacl / GetAce / EqualSid / LocalFree | SDDL converted to SD owned locally and freed; DACL/ACE pointers validated; null/empty DACL refused; SID buffers from CreateWellKnownSid sized/owned. |
| crates/aegis-common/src/win32_service.rs:268-295 | well_known_unprivileged_sids / CreateWellKnownSid | Size queried then allocated; SID buffers owned by Vec. |

### win32_watch.rs (ReadDirectoryChangesW, ADR-016 extension)
| File:line | Reason | SAFETY / invariant |
|---|---|---|
| crates/aegis-common/src/win32_watch.rs:44-72 | CreateFileW/CreateEventW/from_raw_handle | Handles checked; ownership transferred to OwnedHandle once. |
| crates/aegis-common/src/win32_watch.rs:76-147 | ReadDirectoryChangesW/OVERLAPPED/WaitForSingleObject/GetOverlappedResult/CancelIoEx/ResetEvent | OVERLAPPED and buffer live on stack for full async call; timeout path cancels and drains before returning (prevents UAF). |
| crates/aegis-common/src/win32_watch.rs:169-191 | FILE_NOTIFY_INFORMATION pointer walk | Bounds checked against bytes returned by GetOverlappedResult; next_entry_offset validated to avoid infinite loop. |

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
