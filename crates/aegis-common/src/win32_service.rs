// ADR-016 extension: Windows SCM service host glue (unsafe Win32 FFI).

#[cfg(windows)]
pub mod windows {
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex, OnceLock};

    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Foundation::{ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, NO_ERROR};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinWorldSid,
    };
    use windows_sys::Win32::Security::{
        GetAce, GetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE_TYPE, ACE_HEADER, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    type Handler = Box<dyn Fn() + Send + Sync + 'static>;
    type Runner = Box<dyn Fn() + Send + Sync + 'static>;
    static STOP_HANDLER: OnceLock<Handler> = OnceLock::new();
    static HOST_RUNNER: OnceLock<Runner> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();
    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static STOP_CVAR: OnceLock<(Mutex<bool>, Condvar)> = OnceLock::new();

    fn stop_cvar() -> &'static (Mutex<bool>, Condvar) {
        STOP_CVAR.get_or_init(|| (Mutex::new(false), Condvar::new()))
    }

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe extern "system" fn ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        if control == SERVICE_CONTROL_STOP {
            report_stop_pending();
            STOP_REQUESTED.store(true, Ordering::SeqCst);
            if let Some(h) = STOP_HANDLER.get() {
                h();
            }
            let (lock, cv) = stop_cvar();
            if let Ok(mut g) = lock.lock() {
                *g = true;
                cv.notify_all();
            }
            return NO_ERROR;
        }
        NO_ERROR
    }

    pub fn report_stop_pending() {
        if let Some(&h) = STATUS_HANDLE.get() {
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_STOP_PENDING,
                dwControlsAccepted: 0,
                dwWin32ExitCode: NO_ERROR,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 1,
                dwWaitHint: 15_000,
            };
            unsafe {
                let _ = SetServiceStatus(h as SERVICE_STATUS_HANDLE, &status);
            }
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name = to_wide("AegisService");
        let handle =
            RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(ctrl_handler), std::ptr::null());
        if handle.is_null() {
            return;
        }
        let _ = STATUS_HANDLE.set(handle as usize);

        let start_pending = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: SERVICE_START_PENDING,
            dwControlsAccepted: 0,
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 1,
            dwWaitHint: 10_000,
        };
        let _ = SetServiceStatus(handle, &start_pending);

        let running = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: SERVICE_RUNNING,
            dwControlsAccepted: SERVICE_ACCEPT_STOP,
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        let _ = SetServiceStatus(handle, &running);

        // Run host loop if registered; it must return when stop is requested.
        if let Some(run) = HOST_RUNNER.get() {
            run();
        } else {
            // Fallback: block until SCM requests stop.
            let (lock, cv) = stop_cvar();
            if let Ok(mut g) = lock.lock() {
                while !*g && !STOP_REQUESTED.load(Ordering::SeqCst) {
                    g = cv.wait(g).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
        report_stopped();
    }

    pub fn report_stopped() {
        if let Some(&h) = STATUS_HANDLE.get() {
            let status = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_STOPPED,
                dwControlsAccepted: 0,
                dwWin32ExitCode: NO_ERROR,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 0,
            };
            unsafe {
                let _ = SetServiceStatus(h as SERVICE_STATUS_HANDLE, &status);
            }
        }
    }

    pub fn set_stop_handler(handler: impl Fn() + Send + Sync + 'static) {
        let _ = STOP_HANDLER.set(Box::new(handler));
    }

    pub fn set_host_runner(runner: impl Fn() + Send + Sync + 'static) {
        let _ = HOST_RUNNER.set(Box::new(runner));
    }

    pub fn request_stop() {
        STOP_REQUESTED.store(true, Ordering::SeqCst);
        let (lock, cv) = stop_cvar();
        if let Ok(mut g) = lock.lock() {
            *g = true;
            cv.notify_all();
        }
    }

    pub fn stop_requested() -> bool {
        STOP_REQUESTED.load(Ordering::SeqCst)
    }

    /// Attempt to run as SCM service. Returns Ok(true) if dispatcher ran, Ok(false) if not started by SCM.
    pub fn run_service_dispatcher() -> Result<bool, std::io::Error> {
        let name = to_wide("AegisService");
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_ptr() as *mut u16,
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32) {
                return Ok(false);
            }
            return Err(err);
        }

        /// Structurally inspects a service security descriptor SDDL and returns Ok(true)
        /// when the DACL grants any access-allowed ACE to Everyone (S-1-1-0),
        /// BUILTIN\\Users (S-1-5-32-545), or Authenticated Users (S-1-5-11).
        /// Null DACL / empty DACL / parse errors are refused as Err.
        pub fn sddl_dacl_has_unprivileged_allow_ace(sddl: &str) -> Result<bool, String> {
            unsafe {
                let wide = to_wide(sddl);
                let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
                let mut sd_len: u32 = 0;
                let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd as *mut *mut core::ffi::c_void as *mut _,
                    &mut sd_len,
                );
                if ok == 0 {
                    return Err(format!(
                        "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let result = sd_dacl_has_unprivileged_allow_ace(sd as *const _);
                let _ = LocalFree(sd as HLOCAL);
                result
            }
        }

        unsafe fn sd_dacl_has_unprivileged_allow_ace(
            sd: *const core::ffi::c_void,
        ) -> Result<bool, String> {
            let mut present: i32 = 0;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted: i32 = 0;
            let ok =
                GetSecurityDescriptorDacl(sd as *const _, &mut present, &mut dacl, &mut defaulted);
            if ok == 0 {
                return Err(format!(
                    "GetSecurityDescriptorDacl failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if present == 0 || dacl.is_null() {
                return Err("null DACL (refused)".to_owned());
            }
            let ace_count = (*dacl).AceCount as usize;
            if ace_count == 0 {
                return Err("empty DACL (refused)".to_owned());
            }

            let unpriv = well_known_unprivileged_sids()?;
            for i in 0..ace_count {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                let ok = GetAce(dacl as *const _, i as u32, &mut ace);
                if ok == 0 || ace.is_null() {
                    return Err(format!(
                        "GetAce({i}) failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let header = &*(ace as *const ACE_HEADER);
                if header.AceType as u32 != ACCESS_ALLOWED_ACE_TYPE {
                    continue;
                }
                // ACCESS_ALLOWED_ACE layout: ACE_HEADER + ACCESS_MASK + SID
                let sid_ptr = (ace as *const u8)
                    .add(std::mem::size_of::<ACE_HEADER>() + std::mem::size_of::<u32>())
                    as *const core::ffi::c_void;
                for sid in &unpriv {
                    if EqualSid(sid_ptr, sid.as_ptr() as *const _) != 0 {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }

        unsafe fn well_known_unprivileged_sids() -> Result<Vec<Vec<u8>>, String> {
            let mut out = Vec::new();
            for kind in [WinWorldSid, WinBuiltinUsersSid, WinAuthenticatedUserSid] {
                let mut size: u32 = 0;
                let _ =
                    CreateWellKnownSid(kind, std::ptr::null_mut(), std::ptr::null_mut(), &mut size);
                if size == 0 {
                    return Err(format!(
                        "CreateWellKnownSid size query failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut buf = vec![0u8; size as usize];
                let ok = CreateWellKnownSid(
                    kind,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr() as *mut _,
                    &mut size,
                );
                if ok == 0 {
                    return Err(format!(
                        "CreateWellKnownSid failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                buf.truncate(size as usize);
                out.push(buf);
            }
            Ok(out)
        }
        Ok(true)
    }
}
