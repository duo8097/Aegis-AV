// ADR-016 extension: Windows SCM service host glue (unsafe Win32 FFI).

#[cfg(windows)]
pub mod windows {
    use std::os::windows::ffi::OsStrExt;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, NO_ERROR};
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    type Handler = Box<dyn Fn() + Send + Sync + 'static>;
    static STOP_HANDLER: OnceLock<Handler> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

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
            if let Some(h) = STOP_HANDLER.get() {
                h();
            }
            if let Some(&h) = STATUS_HANDLE.get() {
                let status = SERVICE_STATUS {
                    dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                    dwCurrentState: SERVICE_STOP_PENDING,
                    dwControlsAccepted: 0,
                    dwWin32ExitCode: NO_ERROR,
                    dwServiceSpecificExitCode: 0,
                    dwCheckPoint: 0,
                    dwWaitHint: 10_000,
                };
                let _ = SetServiceStatus(h as SERVICE_STATUS_HANDLE, &status);
            }
            return NO_ERROR;
        }
        NO_ERROR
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

        // Real work is run by the caller's host loop; this skeleton only supports stop transition.
        // The host should block in its own loop and call report_stopped() on exit.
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
}
