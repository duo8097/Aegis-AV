use std::io;

#[cfg(windows)]
pub struct PipeServer {
    handle: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeClientIdentity {
    pub pid: u32,
    pub is_system: bool,
    pub is_administrator: bool,
}

#[cfg(windows)]
pub fn create_pipe_server(
    pipe_name: &str,
    max_instances: u32,
    out_buffer: u32,
    in_buffer: u32,
) -> io::Result<PipeServer> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let wide: Vec<u16> = OsStr::new(pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let sddl: Vec<u16> = OsStr::new("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            out_buffer,
            in_buffer,
            0,
            &sa,
        )
    };
    unsafe {
        if !sd.is_null() {
            let _ = LocalFree(sd as HANDLE);
        }
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let last = unsafe { GetLastError() };
    if last == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = windows_sys::Win32::Foundation::CloseHandle(handle);
        }
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "pipe name already exists",
        ));
    }
    let owned = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(handle as _) };
    Ok(PipeServer { handle: owned })
}

#[cfg(windows)]
pub fn connect_pipe(server: &PipeServer) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn ConnectNamedPipe(
            hNamedPipe: windows_sys::Win32::Foundation::HANDLE,
            lpOverlapped: *mut core::ffi::c_void,
        ) -> i32;
    }
    let ok = unsafe { ConnectNamedPipe(server.handle.as_raw_handle() as _, std::ptr::null_mut()) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(535) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
pub fn disconnect_pipe(server: &PipeServer) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;
    let ok = unsafe { DisconnectNamedPipe(server.handle.as_raw_handle() as _) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
pub fn read_pipe_frame(server: &PipeServer, max_len: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::from(unsafe { duplicate_handle(&server.handle)? });
    let mut len_buf = [0u8; 4];
    f.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut body = vec![0u8; len];
    f.read_exact(&mut body)?;
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&len_buf);
    frame.extend_from_slice(&body);
    Ok(frame)
}

#[cfg(windows)]
pub fn write_pipe_frame(server: &PipeServer, frame: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::from(unsafe { duplicate_handle(&server.handle)? });
    f.write_all(frame)?;
    f.flush()?;
    Ok(())
}

#[cfg(windows)]
unsafe fn duplicate_handle(
    h: &std::os::windows::io::OwnedHandle,
) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut out: HANDLE = std::ptr::null_mut();
    let process = GetCurrentProcess();
    let ok = DuplicateHandle(
        process,
        h.as_raw_handle() as _,
        process,
        &mut out,
        0,
        0,
        DUPLICATE_SAME_ACCESS,
    );
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(std::os::windows::io::OwnedHandle::from_raw_handle(out as _))
}

#[cfg(windows)]
pub fn pipe_client_identity(server: &PipeServer) -> io::Result<PipeClientIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, ImpersonateNamedPipeClient,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(server.handle.as_raw_handle() as _, &mut pid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // Impersonate only to read the client token, then revert immediately.
    let ok = unsafe { ImpersonateNamedPipeClient(server.handle.as_raw_handle() as _) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let revert_ok = unsafe { RevertToSelf() };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if revert_ok == 0 {
            let _ = unsafe { RevertToSelf() };
        }
        return Err(err);
    }
    if revert_ok == 0 {
        unsafe {
            let _ = CloseHandle(token);
        }
        return Err(io::Error::last_os_error());
    }
    let ident = identify_token(token);
    unsafe {
        let _ = CloseHandle(token);
    }
    ident.map(|(is_system, is_admin)| PipeClientIdentity {
        pid,
        is_system,
        is_administrator: is_admin,
    })
}

#[cfg(windows)]
fn identify_token(token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<(bool, bool)> {
    use windows_sys::Win32::Security::{AllocateAndInitializeSid, CheckTokenMembership, FreeSid};
    unsafe fn check_sid(
        token: windows_sys::Win32::Foundation::HANDLE,
        sub1: u32,
        sub2: u32,
        count: u8,
    ) -> io::Result<bool> {
        let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
        let auth = windows_sys::Win32::Security::SID_IDENTIFIER_AUTHORITY {
            Value: [0, 0, 0, 0, 0, 5],
        };
        let ok = AllocateAndInitializeSid(&auth, count, sub1, sub2, 0, 0, 0, 0, 0, 0, &mut sid);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut is_member: i32 = 0;
        let ok = CheckTokenMembership(token, sid, &mut is_member);
        let _ = FreeSid(sid);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(is_member != 0)
    }
    let is_system = unsafe { check_sid(token, 18, 0, 1)? };
    let is_admin = unsafe { check_sid(token, 32, 544, 2)? };
    Ok((is_system, is_admin))
}

#[cfg(not(windows))]
pub fn create_pipe_server(
    _pipe_name: &str,
    _max_instances: u32,
    _out_buffer: u32,
    _in_buffer: u32,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "named pipe server is Windows-only",
    ))
}

#[cfg(windows)]
impl PipeServer {
    #[must_use]
    pub fn raw_handle_value(&self) -> isize {
        use std::os::windows::io::AsRawHandle;
        self.handle.as_raw_handle() as isize
    }
}

#[cfg(windows)]
pub fn read_pipe_frame_from_handle(handle: isize, max_len: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    // Duplicate so we don't close the original.
    let mut src = std::ptr::null_mut();
    let process = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
    let ok = unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            process,
            handle as _,
            process,
            &mut src,
            0,
            0,
            windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut f = std::fs::File::from(unsafe { OwnedHandle::from_raw_handle(src as _) });
    let mut len_buf = [0u8; 4];
    f.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut body = vec![0u8; len];
    f.read_exact(&mut body)?;
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&len_buf);
    frame.extend_from_slice(&body);
    Ok(frame)
}
