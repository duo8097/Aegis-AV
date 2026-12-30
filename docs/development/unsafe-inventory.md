# Unsafe Inventory (M3)

All `unsafe` code is confined to ADR-016 allowlisted modules:
- `crates/aegis-common/src/win32.rs` (pre-existing M0-M2)
- `crates/aegis-common/src/win32_pipe.rs` (M3 named-pipe transport, ADR-016 extension)
- `crates/aegis-common/src/win32_service.rs` (M3 SCM host glue, ADR-016 extension)
- `crates/aegis-common/src/win32_watch.rs` (M3 ReadDirectoryChangesW watcher backend, ADR-016 extension)

Workspace lint remains `unsafe_code = "deny"`; these modules carry explicit `#![allow(unsafe_code)]`.

## M3 additions (review focus)

| File:line | Reason | SAFETY / invariant |
|---|---|---|
| crates/aegis-common/src/win32_pipe.rs:3 | module-level ADR-016 extension | Only this module contains pipe unsafe; callers use safe API. |
| crates/aegis-common/src/win32_pipe.rs:20 | Send for handle wrapper | Raw HANDLE is process-owned and only used via synchronized OS calls; no aliasing mutable Rust state. |
| crates/aegis-common/src/win32_pipe.rs:24-26 | CloseHandle on drop | Handle is valid and uniquely owned by PipeServer. |
| crates/aegis-common/src/win32_pipe.rs:63-70 | ConvertStringSecurityDescriptorToSecurityDescriptorW | SDDL is a static valid string; out pointer receives local-alloc SD freed below. |
| crates/aegis-common/src/win32_pipe.rs:78-90 | CreateNamedPipeW | Wide name is NUL-terminated; SA points to valid SD for duration of call; returns handle or INVALID_HANDLE_VALUE. |
| crates/aegis-common/src/win32_pipe.rs:92-96 | LocalFree SD / CloseHandle on error | SD non-null checked; handle valid on error path. |
| crates/aegis-common/src/win32_pipe.rs:101-108 | GetLastError / CloseHandle / OwnedHandle::from_raw_handle | Handle is a live Win32 handle on success; ownership transferred to OwnedHandle exactly once. |
| crates/aegis-common/src/win32_pipe.rs:119-125 | ConnectNamedPipe + raw handle | Handle is valid for PipeServer lifetime; overlapped is null for synchronous connect. |
| crates/aegis-common/src/win32_pipe.rs:133-136 | DisconnectNamedPipe | Handle is valid server endpoint. |
| crates/aegis-common/src/win32_pipe.rs:143-151 | DuplicateHandle for read | Duplicates process handle with SAME_ACCESS; out handle checked; original remains owned by PipeServer. |
| crates/aegis-common/src/win32_pipe.rs:165-174 | DuplicateHandle for write | Same as read. |
| crates/aegis-common/src/win32_pipe.rs:193-208 | GetNamedPipeClientProcessId/OpenProcess/OpenProcessToken/CloseHandle | Handles checked for null/zero; each opened handle closed on all paths; no impersonation. |
| crates/aegis-common/src/win32_pipe.rs:214-233 | AllocateAndInitializeSid/CheckTokenMembership/FreeSid | SID authority/value valid for NT authority; sid freed on all paths; token handle borrowed. |
| crates/aegis-common/src/win32_pipe.rs:245-270 | read_pipe_frame_from_handle DuplicateHandle/read | Raw handle value is duplicated into owned handle before use; no close of original; bounds checked before allocation. |
| crates/aegis-common/src/win32_service.rs:30-56 | SCM ctrl handler / SetServiceStatus | Handler uses only atomic/OnceLock state and Win32 status calls; status handle stored once; no Rust aliasing. |
| crates/aegis-common/src/win32_service.rs:61-100 | service_main / RegisterServiceCtrlHandlerExW / SetServiceStatus | NUL-terminated name pointer valid for call; handle checked for null; status structs are plain POD. |
| crates/aegis-common/src/win32_service.rs:108-121 | report_stopped / SetServiceStatus | Uses stored handle only after registration. |
| crates/aegis-common/src/win32_service.rs:133-149 | StartServiceCtrlDispatcherW | Service table has NUL name/proc terminator; pointers valid for duration of call. |

| crates/aegis-common/src/win32_watch.rs:1 | module-level ADR-016 extension | Only this module contains watcher unsafe; callers use safe API. |
| crates/aegis-common/src/win32_watch.rs:* | CreateFileW/ReadDirectoryChangesW/OVERLAPPED/WaitForSingleObject/GetOverlappedResult/CancelIoEx | Handles are owned by OwnedHandle; OVERLAPPED lives on stack for duration of call; buffer is valid and sized; cancel+drain on timeout prevents use-after-free of overlapped/buffer. |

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
