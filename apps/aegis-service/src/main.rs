use aegis_service::host::{
    load_persisted_crash_state, load_trusted_config, persist_crash_state, ConfigCell,
    CrashLoopPolicy, ServiceControl, ServiceRunState,
};
use aegis_service::ipc::server::{self, PipeServerConfig};
use aegis_service::service::{InMemoryDetectionStore, ServiceHost};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn default_config_path() -> PathBuf {
    if let Ok(p) = std::env::var("AEGIS_CONFIG_PATH") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            return PathBuf::from(pd).join("Aegis").join("config.json");
        }
    }
    PathBuf::from("config.json")
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            return PathBuf::from(pd).join("Aegis");
        }
    }
    PathBuf::from(".")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let console = args.iter().any(|a| a == "--console");
    let config_path = args
        .windows(2)
        .find(|w| w[0] == "--config")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(default_config_path);

    let control = Arc::new(ServiceControl::default());
    control.set_state(ServiceRunState::Starting);

    if console {
        eprintln!("aegis-service: console mode (no SCM, dev-only).");
        run_console(control);
        return;
    }

    #[cfg(windows)]
    {
        let control2 = control.clone();
        let cfg_path2 = config_path.clone();
        aegis_common::win32_service::windows::set_host_runner(move || {
            run_host(control2.clone(), cfg_path2.clone());
        });
        let stop_control = control.clone();
        aegis_common::win32_service::windows::set_stop_handler(move || {
            stop_control.request_stop();
        });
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
        let _ = (control, config_path);
        eprintln!("aegis-service: Windows-only service host");
        std::process::exit(1);
    }
}

fn run_console(control: Arc<ServiceControl>) {
    // Dev-only console mode: no SCM, no trusted ProgramData paths required.
    // Uses in-memory state only; not the production SCM host path.
    let config = aegis_common::Config::default();
    let _config_cell = ConfigCell::new(config);
    control.set_state(ServiceRunState::Running);
    let stop = Arc::new(AtomicBool::new(false));
    let host = Arc::new(Mutex::new(ServiceHost::new(
        InMemoryDetectionStore::new(),
        ConsoleQuarantineStore,
    )));
    // Dev-only: never bind production pipe name.
    let cfg = PipeServerConfig {
        pipe_name: r"\\.\pipe\aegis-av-console".to_owned(),
        ..PipeServerConfig::default()
    };
    let _ = server::run_named_pipe_server_concurrent(host, cfg, stop);
    control.set_state(ServiceRunState::Stopped);
}

#[cfg(windows)]
fn run_host(control: Arc<ServiceControl>, config_path: PathBuf) {
    let policy = CrashLoopPolicy::default();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    // Load trusted config + crash state. Fail closed (safe mode) on any trust/parse error.
    let (config, mut crash_state) = match load_startup_state(&config_path, &policy, now_ms) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("aegis-service: startup trust/config failure (fail closed): {e}");
            control.set_state(ServiceRunState::SafeMode);
            wait_for_stop(&control);
            control.set_state(ServiceRunState::Stopped);
            return;
        }
    };

    let config_cell = Arc::new(ConfigCell::new(config.clone()));

    // Compute watcher exclusion roots once at startup. Fail closed if unresolved.
    let watcher_denied_prefixes = match aegis_service::host::watcher_denied_prefixes(&config) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("aegis-service: watcher exclusion roots unresolved (fail closed): {e}");
            control.set_state(ServiceRunState::SafeMode);
            wait_for_stop(&control);
            control.set_state(ServiceRunState::Stopped);
            return;
        }
    };
    // Wired for watcher/scheduler consumers (slice 2 starts watcher; roots are precomputed here).
    let _watcher_config = aegis_service::watch::debounce::WatcherConfig {
        debounce: std::time::Duration::from_millis(config.service.watcher_debounce_ms),
        max_items: config.service.watcher_queue_max_items,
        max_bytes: config.service.watcher_queue_max_bytes,
        denied_prefixes: watcher_denied_prefixes,
    };

    if crash_state.safe_mode {
        control.set_state(ServiceRunState::SafeMode);
        eprintln!("aegis-service: safe mode (crash-loop detected)");
        // Safe mode: disable watcher/monitor/scanner. Keep IPC diagnostics if possible?
        // For now, do not start watchers/scanners; block until stop.
        wait_for_stop(&control);
        control.set_state(ServiceRunState::Stopped);
        let _ = persist_clean_shutdown(&config.data_dir, &mut crash_state);
        return;
    }

    if let Err(e) = persist_crash_state(&config.data_dir, &crash_state) {
        eprintln!("aegis-service: cannot persist crash state (fail closed): {e}");
        control.set_state(ServiceRunState::SafeMode);
        wait_for_stop(&control);
        control.set_state(ServiceRunState::Stopped);
        return;
    }

    control.set_state(ServiceRunState::Running);
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let control2 = control.clone();
    // Bridge SCM stop -> pipe stop.
    std::thread::spawn(move || {
        while !control2.stop_requested() {
            #[cfg(windows)]
            if aegis_common::win32_service::windows::stop_requested() {
                control2.request_stop();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        stop2.store(true, Ordering::SeqCst);
    });

    // Run IPC server (bounded, authz enforced). Watchers/scheduler wiring is step 3+.
    let reload_config_path = config_path.clone();
    let reload_data_dir = config.data_dir.clone();
    let reload_cell = config_cell.clone();
    let host = Arc::new(Mutex::new(
        ServiceHost::new(InMemoryDetectionStore::new(), ConsoleQuarantineStore).with_reload_hook(
            move || {
                let cfg = load_trusted_config(&reload_config_path, &reload_data_dir)?;
                reload_cell.swap(cfg);
                Ok("config reloaded".to_owned())
            },
        ),
    ));
    // One source of truth: derive enforced pipe limits from validated ServiceConfig.
    // Frame/body size is a single constant (codec::MAX_FRAME_BYTES), not a config knob.
    let pipe_cfg = PipeServerConfig {
        max_instances: config.service.ipc_max_connections.max(1) as u32,
        max_frame_bytes: aegis_service::ipc::codec::MAX_FRAME_BYTES,
        max_requests_per_connection: config.service.ipc_max_requests_per_connection,
        rate_window_ms: config.service.ipc_rate_limit_window_ms,
        read_timeout_ms: config.service.ipc_read_timeout_ms,
        connection_deadline_ms: config.service.ipc_connection_deadline_ms,
        ..PipeServerConfig::default()
    };
    let pipe_result = server::run_named_pipe_server_concurrent(host, pipe_cfg, stop);

    match pipe_result {
        Ok(()) => {
            // Clean shutdown (intentional stop).
            let _ = persist_clean_shutdown(&config.data_dir, &mut crash_state);
            control.set_state(ServiceRunState::Stopped);
        }
        Err(e) => {
            // Do not record clean shutdown: keep crash-loop signal for persistent bind/auth failures.
            eprintln!("aegis-service: pipe server failed (fail closed): {e}");
            control.set_state(ServiceRunState::SafeMode);
            control.set_state(ServiceRunState::Stopped);
        }
    }
}

#[cfg(windows)]
fn load_startup_state(
    config_path: &std::path::Path,
    policy: &CrashLoopPolicy,
    now_ms: u64,
) -> Result<(aegis_common::Config, aegis_service::host::CrashLoopState), String> {
    let expected_data_dir = default_data_dir();
    let config = load_trusted_config(config_path, &expected_data_dir)?;
    let crash_state = load_persisted_crash_state(&config.data_dir, policy, now_ms)?;
    Ok((config, crash_state))
}

#[cfg(windows)]
fn wait_for_stop(control: &ServiceControl) {
    while !control.stop_requested() {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[cfg(windows)]
fn persist_clean_shutdown(
    data_dir: &std::path::Path,
    st: &mut aegis_service::host::CrashLoopState,
) -> Result<(), String> {
    st.record_clean_shutdown();
    persist_crash_state(data_dir, st)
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
