// ADR-016 extension: real ReadDirectoryChangesW watcher backend (unsafe Win32 FFI).
#![allow(unsafe_code)]

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{
        ERROR_NOTIFY_ENUM_DIR, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
        FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
        FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum WatchSignal {
        Changed(PathBuf),
        Overflow,
    }

    pub struct DirWatcher {
        dir: PathBuf,
        dir_handle: OwnedHandle,
        event: OwnedHandle,
    }

    impl DirWatcher {
        pub fn open(dir: &Path) -> io::Result<Self> {
            let wide: Vec<u16> = OsStr::new(dir)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: handle is valid and uniquely owned.
            let dir_handle = unsafe { OwnedHandle::from_raw_handle(handle as _) };
            let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: event handle is valid and uniquely owned.
            let event = unsafe { OwnedHandle::from_raw_handle(ev as _) };
            Ok(Self {
                dir: dir.to_path_buf(),
                dir_handle,
                event,
            })
        }

        /// Poll for changes with a timeout. Returns empty vec on timeout.
        pub fn poll(&mut self, timeout_ms: u32) -> io::Result<Vec<WatchSignal>> {
            let mut buf = vec![0u8; 64 * 1024];
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = self.event.as_raw_handle() as HANDLE;
            // Reset event
            unsafe {
                windows_sys::Win32::System::Threading::ResetEvent(
                    self.event.as_raw_handle() as HANDLE
                );
            }

            let filter = FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_LAST_WRITE
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_CREATION;
            let ok = unsafe {
                ReadDirectoryChangesW(
                    self.dir_handle.as_raw_handle() as HANDLE,
                    buf.as_mut_ptr() as *mut _,
                    buf.len() as u32,
                    1, // watch subtree
                    filter,
                    std::ptr::null_mut(),
                    &mut overlapped,
                    None,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_NOTIFY_ENUM_DIR as i32) {
                    return Ok(vec![WatchSignal::Overflow]);
                }
                return Err(err);
            }

            let wait =
                unsafe { WaitForSingleObject(self.event.as_raw_handle() as HANDLE, timeout_ms) };
            if wait == WAIT_TIMEOUT {
                // Cancel pending I/O to avoid buffer reuse issues.
                unsafe {
                    let _ = CancelIoEx(self.dir_handle.as_raw_handle() as HANDLE, &overlapped);
                }
                // Drain completion.
                let mut bytes: u32 = 0;
                unsafe {
                    let _ = GetOverlappedResult(
                        self.dir_handle.as_raw_handle() as HANDLE,
                        &overlapped,
                        &mut bytes,
                        0,
                    );
                }
                return Ok(Vec::new());
            }
            if wait != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }

            let mut bytes: u32 = 0;
            let ok = unsafe {
                GetOverlappedResult(
                    self.dir_handle.as_raw_handle() as HANDLE,
                    &overlapped,
                    &mut bytes,
                    0,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_NOTIFY_ENUM_DIR as i32) {
                    return Ok(vec![WatchSignal::Overflow]);
                }
                return Err(err);
            }
            if bytes == 0 {
                // Buffer overflow indicated by ReadDirectoryChangesW.
                return Ok(vec![WatchSignal::Overflow]);
            }
            Ok(parse_notify(&buf[..bytes as usize], &self.dir))
        }

        pub fn dir(&self) -> &Path {
            &self.dir
        }
    }

    pub(crate) fn parse_notify(buf: &[u8], base: &Path) -> Vec<WatchSignal> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        if buf.is_empty() {
            // Should be handled by caller, but never silently drop.
            return vec![WatchSignal::Overflow];
        }
        loop {
            // Need at least NextEntryOffset(u32)+Action(u32)+FileNameLength(u32).
            if offset + 12 > buf.len() {
                return vec![WatchSignal::Overflow];
            }
            // SAFETY: bounds checked above; read_unaligned avoids unaligned-reference UB on u8 buffer.
            let base_ptr = unsafe { buf.as_ptr().add(offset) };
            let next_entry_offset =
                unsafe { std::ptr::read_unaligned(base_ptr.cast::<u32>()) } as usize;
            let action = unsafe { std::ptr::read_unaligned(base_ptr.add(4).cast::<u32>()) };
            let name_len =
                unsafe { std::ptr::read_unaligned(base_ptr.add(8).cast::<u32>()) } as usize;
            let name_off = offset + 12;
            if name_len == 0 || name_off + name_len > buf.len() {
                // Truncated/malformed record: rescan dirty scope.
                return vec![WatchSignal::Overflow];
            }
            let name_bytes = &buf[name_off..name_off + name_len];
            let mut u16s = Vec::with_capacity(name_len / 2);
            let (chunks, rem) = name_bytes.as_chunks::<2>();
            if !rem.is_empty() {
                return vec![WatchSignal::Overflow];
            }
            for chunk in chunks {
                u16s.push(u16::from_le_bytes(*chunk));
            }
            let name = String::from_utf16_lossy(&u16s);
            let path = base.join(name);
            if matches!(
                action,
                FILE_ACTION_ADDED
                    | FILE_ACTION_MODIFIED
                    | FILE_ACTION_REMOVED
                    | FILE_ACTION_RENAMED_NEW_NAME
                    | FILE_ACTION_RENAMED_OLD_NAME
            ) {
                out.push(WatchSignal::Changed(path));
            } else {
                // Unknown action but structurally parseable: treat conservatively as changed.
                out.push(WatchSignal::Changed(path));
            }
            if next_entry_offset == 0 {
                break;
            }
            // Prevent infinite loop / out-of-bounds from malformed offset.
            if next_entry_offset < 12 || offset.saturating_add(next_entry_offset) > buf.len() {
                return vec![WatchSignal::Overflow];
            }
            offset += next_entry_offset;
        }
        if out.is_empty() {
            // Non-zero bytes but no parseable records => overflow/rescan (never silently drop).
            return vec![WatchSignal::Overflow];
        }
        out
    }
}

#[cfg(windows)]
pub use windows_impl::{DirWatcher, WatchSignal};

#[cfg(not(windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchSignal {
    Changed(std::path::PathBuf),
    Overflow,
}

#[cfg(not(windows))]
pub struct DirWatcher;

#[cfg(not(windows))]
impl DirWatcher {
    pub fn open(_dir: &std::path::Path) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows-only",
        ))
    }
    pub fn poll(&mut self, _timeout_ms: u32) -> std::io::Result<Vec<WatchSignal>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows-only",
        ))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::windows_impl::{parse_notify, WatchSignal};
    use std::path::PathBuf;

    fn make_record(next: u32, action: u32, name: &str) -> Vec<u8> {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_len = (name_u16.len() * 2) as u32;
        let mut buf = Vec::new();
        buf.extend_from_slice(&next.to_le_bytes());
        buf.extend_from_slice(&action.to_le_bytes());
        buf.extend_from_slice(&name_len.to_le_bytes());
        for c in name_u16 {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        buf
    }

    #[test]
    fn parse_notify_empty_buffer_is_overflow() {
        let out = parse_notify(&[], &PathBuf::from("C:\\root"));
        assert_eq!(out, vec![WatchSignal::Overflow]);
    }

    #[test]
    fn parse_notify_truncated_header_is_overflow() {
        let out = parse_notify(&[1, 2, 3], &PathBuf::from("C:\\root"));
        assert_eq!(out, vec![WatchSignal::Overflow]);
    }

    #[test]
    fn parse_notify_truncated_name_is_overflow() {
        // name_len says 10 bytes but only 2 bytes present
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_le_bytes()); // next
        buf.extend_from_slice(&3u32.to_le_bytes()); // action FILE_ACTION_MODIFIED
        buf.extend_from_slice(&10u32.to_le_bytes()); // name_len
        buf.extend_from_slice(&b"ab"[..]); // truncated
        let out = parse_notify(&buf, &PathBuf::from("C:\\root"));
        assert_eq!(out, vec![WatchSignal::Overflow]);
    }

    #[test]
    fn parse_notify_bad_next_offset_is_overflow() {
        let mut buf = make_record(1, 3, "a.txt"); // next=1 is invalid (<12)
                                                  // pad to look like there could be more
        buf.extend_from_slice(&[0u8; 16]);
        let out = parse_notify(&buf, &PathBuf::from("C:\\root"));
        assert_eq!(out, vec![WatchSignal::Overflow]);
    }

    #[test]
    fn parse_notify_zero_name_len_is_overflow() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // zero name len
        let out = parse_notify(&buf, &PathBuf::from("C:\\root"));
        assert_eq!(out, vec![WatchSignal::Overflow]);
    }

    #[test]
    fn parse_notify_nonzero_bytes_but_no_actionable_records_is_not_silent() {
        // Structurally parseable unknown-action record is treated conservatively as Changed (not silent drop).
        let buf = make_record(0, 0xDEAD_BEEF, "x.txt");
        let out = parse_notify(&buf, &PathBuf::from("C:\\root"));
        assert_eq!(
            out,
            vec![WatchSignal::Changed(PathBuf::from("C:\\root\\x.txt"))]
        );
    }

    #[test]
    fn parse_notify_valid_record_parses() {
        let buf = make_record(0, 3 /* FILE_ACTION_MODIFIED */, "a.txt");
        let out = parse_notify(&buf, &PathBuf::from("C:\\root"));
        assert_eq!(
            out,
            vec![WatchSignal::Changed(PathBuf::from("C:\\root\\a.txt"))]
        );
    }
}
