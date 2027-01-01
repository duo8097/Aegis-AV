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
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL};
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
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

    /// Controls we accept in each service state. PRESHUTDOWN is intentionally not advertised
    /// because we do not implement preshutdown checkpoints/wait-hint extension.
    fn accepted_controls_for_state(current_state: u32) -> u32 {
        match current_state {
            SERVICE_RUNNING => SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            _ => 0,
        }
    }

    fn is_stop_control(control: u32) -> bool {
        matches!(control, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN)
    }

    fn status_for_state(current_state: u32, checkpoint: u32, wait_hint_ms: u32) -> SERVICE_STATUS {
        SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: current_state,
            dwControlsAccepted: accepted_controls_for_state(current_state),
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: checkpoint,
            dwWaitHint: wait_hint_ms,
        }
    }

    unsafe extern "system" fn ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        if is_stop_control(control) {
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
            let status = status_for_state(SERVICE_STOP_PENDING, 1, 15_000);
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

        let start_pending = status_for_state(SERVICE_START_PENDING, 1, 10_000);
        let _ = SetServiceStatus(handle, &start_pending);

        let running = status_for_state(SERVICE_RUNNING, 0, 0);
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
            let status = status_for_state(SERVICE_STOPPED, 0, 0);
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

        Ok(true)
    }

    /// Structurally validates a service security descriptor SDDL using the M2 private-path
    /// allowlist policy: only SYSTEM and BUILTIN\Administrators may appear in the DACL.
    /// Null DACL / empty DACL / unknown ACE types / any other trustee => Err (fail closed).
    /// Returns Ok(false) when the DACL is allowlist-compliant (no unprivileged grants).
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
            let mut present: i32 = 0;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted: i32 = 0;
            let ok =
                GetSecurityDescriptorDacl(sd as *mut _, &mut present, &mut dacl, &mut defaulted);
            let result = if ok == 0 {
                Err(format!(
                    "GetSecurityDescriptorDacl failed: {}",
                    std::io::Error::last_os_error()
                ))
            } else if present == 0 || dacl.is_null() {
                Err("null DACL (refused)".to_owned())
            } else {
                // Share M2 verify_private_path trustee policy: only SYSTEM/Administrators.
                match crate::win32::platform::verify_dacl(dacl as *const ACL) {
                    Ok(()) => Ok(false),
                    Err(e) => Err(format!("service DACL not allowlist-compliant: {e}")),
                }
            };
            let _ = LocalFree(sd as HLOCAL);
            result
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn service_control_mask_by_state() {
            let start = status_for_state(SERVICE_START_PENDING, 1, 10_000);
            assert_eq!(start.dwCurrentState, SERVICE_START_PENDING);
            assert_eq!(start.dwControlsAccepted, 0);

            let running = status_for_state(SERVICE_RUNNING, 0, 0);
            assert_eq!(running.dwCurrentState, SERVICE_RUNNING);
            assert_eq!(
                running.dwControlsAccepted,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            );

            let stop_pending = status_for_state(SERVICE_STOP_PENDING, 1, 15_000);
            assert_eq!(stop_pending.dwCurrentState, SERVICE_STOP_PENDING);
            assert_eq!(stop_pending.dwControlsAccepted, 0);

            let stopped = status_for_state(SERVICE_STOPPED, 0, 0);
            assert_eq!(stopped.dwCurrentState, SERVICE_STOPPED);
            assert_eq!(stopped.dwControlsAccepted, 0);
        }

        #[test]
        fn stop_control_mapping_accepts_stop_and_shutdown_only() {
            assert!(is_stop_control(SERVICE_CONTROL_STOP));
            assert!(is_stop_control(SERVICE_CONTROL_SHUTDOWN));
            assert!(!is_stop_control(0x0000000F)); // PRESHUTDOWN not advertised/handled
            assert!(!is_stop_control(9999));
        }
    }
}
