use aegis_service::host::{
    ConfigCell, CrashLoopPolicy, CrashLoopState, ServiceControl, ServiceRunState,
};
use aegis_service::ipc::server::{self, PipeServerConfig};
use aegis_service::service::{InMemoryDetectionStore, ServiceHost};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let console = args.iter().any(|a| a == "--console");

    let config = aegis_common::Config::default();
    let _config_cell = ConfigCell::new(config);
    let control = Arc::new(ServiceControl::default());
    control.set_state(ServiceRunState::Starting);

    // Crash-loop/safe-mode check (pure logic; persistent counter storage is TODO).
    let mut crash = CrashLoopState::default();
    let policy = CrashLoopPolicy::default();
    crash.record_start(0, &policy);
    if crash.safe_mode {
        control.set_state(ServiceRunState::SafeMode);
        eprintln!("aegis-service: entering safe mode (crash-loop detected)");
        // In safe mode we would disable watcher/monitor and keep IPC available for diagnostics.
    } else {
        control.set_state(ServiceRunState::Running);
    }

    if console {
        eprintln!("aegis-service: console mode (no SCM). Press Ctrl+C to stop.");
        // Minimal console loop: serve pipe until process is terminated.
        let mut host = ServiceHost::new(InMemoryDetectionStore::new(), ConsoleQuarantineStore);
        let cfg = PipeServerConfig::default();
        let _ = server::run_named_pipe_server(&mut host, &cfg);
        control.set_state(ServiceRunState::Stopped);
        return;
    }

    // SCM mode: attempt dispatcher; fall back to message when not started by SCM.
    #[cfg(windows)]
    {
        match aegis_common::win32_service::windows::run_service_dispatcher() {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("aegis-service: not started by SCM (use --console for local run)");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("aegis-service: SCM dispatcher failed: {e}");
                std::process::exit(1);
            }
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("aegis-service: Windows-only service host");
        std::process::exit(1);
    }
}

#[derive(Debug, Default)]
struct ConsoleQuarantineStore;
impl aegis_service::service::QuarantineStoreApi for ConsoleQuarantineStore {
    fn quarantine_candidate(
        &mut self,
        _candidate: &aegis_quarantine::QuarantineCandidate,
    ) -> Result<String, aegis_quarantine::QuarantineError> {
        Err(aegis_quarantine::QuarantineError::NotEligible(
            "console mode: no store wired".to_owned(),
        ))
    }
    fn restore_item(
        &mut self,
        item_id: &aegis_service::ipc::QuarantineItemId,
    ) -> Result<String, aegis_quarantine::QuarantineError> {
        Err(aegis_quarantine::QuarantineError::NotFound(
            item_id.0.clone(),
        ))
    }
    fn purge_item(
        &mut self,
        item_id: &aegis_service::ipc::QuarantineItemId,
    ) -> Result<(), aegis_quarantine::QuarantineError> {
        Err(aegis_quarantine::QuarantineError::NotFound(
            item_id.0.clone(),
        ))
    }
}
