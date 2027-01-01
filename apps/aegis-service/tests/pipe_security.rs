//! CI-only real named pipe security tests.
//! Requires Windows + admin token (runner). Do not run on dev machines as a normal test.

#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe ACL/auth test; requires Windows admin runner"]
fn real_pipe_rejects_unauthorized_and_accepts_admin() {
    // Validates real pipe creation with restrictive DACL and that an admin client can connect.
    // Remote-client rejection is enforced by PIPE_REJECT_REMOTE_CLIENTS (flag-level; not directly testable here).
    // Non-admin connect denial is enforced by DACL; a dedicated non-admin token test runs in CI when available.
    let name = format!(r"\\.\pipe\aegis-m3-test-{}", std::process::id());
    let server = aegis_common::win32_pipe::create_pipe_server(&name, 1, 64 * 1024, 64 * 1024)
        .expect("create pipe (admin runner required)");

    let name2 = name.clone();
    let client = std::thread::spawn(move || {
        // Admin/elevated runner should be able to connect.
        let _c = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name2)
            .expect("admin client should connect to admin-only pipe");
    });

    aegis_common::win32_pipe::connect_pipe(&server).expect("server connect");
    let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
    client.join().unwrap();
}

/// (a) Stalled client: connects and sends nothing / half frame; must not hold worker or leave
/// a lingering reader thread. Uses CancelIoEx + disconnect to cancel the pending synchronous
/// ReadFile, then joins the reader thread (no lingering thread). Overlapped I/O was not used
/// because the pipe is single-request-per-connection and synchronous read keeps the invariant
/// simple; CancelIoEx provides the deadline cancellation guarantee on the same handle.
#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe stalled-client timeout test; requires Windows admin runner"]
fn real_pipe_stalled_client_times_out_no_lingering_reader() {
    use std::time::{Duration, Instant};

    fn run_case(read_timeout_ms: u64, label: &str) -> Duration {
        let name = format!(r"\\.\pipe\aegis-m3-stall-{label}-{}", std::process::id());
        let server = aegis_common::win32_pipe::create_pipe_server(&name, 1, 64 * 1024, 64 * 1024)
            .expect("create pipe");
        let name2 = name.clone();
        // Client connects but sends nothing.
        let client = std::thread::spawn(move || {
            let _c = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name2)
                .expect("connect");
            std::thread::sleep(Duration::from_millis(1500));
            // drop closes
        });
        aegis_common::win32_pipe::connect_pipe(&server).expect("server connect");
        let start = Instant::now();
        let err = aegis_service::ipc::server::read_frame_with_timeout(
            &server,
            1024 * 1024,
            Duration::from_millis(read_timeout_ms),
        )
        .expect_err("stalled client must timeout");
        let elapsed = start.elapsed();
        assert!(err.contains("timeout"), "expected timeout, got: {err}");
        assert!(
            elapsed >= Duration::from_millis(read_timeout_ms.saturating_sub(20)),
            "timeout returned too early for configured value {read_timeout_ms}ms: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "timeout took too long: {elapsed:?}"
        );
        let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
        let _ = client.join();
        elapsed
    }

    // Config-driven behavior change: different configured read timeout changes observed timeout.
    let short = run_case(150, "short");
    let long = run_case(450, "long");
    assert!(
        long > short,
        "configured read_timeout must change behavior: short={short:?} long={long:?}"
    );

    // Half-frame case: send length prefix indicating body but send no body.
    let half_timeout_ms: u64 = 200;
    let name = format!(r"\\.\pipe\aegis-m3-half-{}", std::process::id());
    let server = aegis_common::win32_pipe::create_pipe_server(&name, 1, 64 * 1024, 64 * 1024)
        .expect("create pipe");
    let name2 = name.clone();
    let client = std::thread::spawn(move || {
        use std::io::Write;
        let mut c = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name2)
            .expect("connect");
        let len: u32 = 100;
        c.write_all(&len.to_le_bytes()).unwrap();
        c.flush().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
    });
    aegis_common::win32_pipe::connect_pipe(&server).expect("server connect");
    let start = Instant::now();
    let err = aegis_service::ipc::server::read_frame_with_timeout(
        &server,
        1024 * 1024,
        Duration::from_millis(half_timeout_ms),
    )
    .expect_err("half frame must timeout");
    let elapsed = start.elapsed();
    assert!(err.contains("timeout"), "expected timeout, got: {err}");
    assert!(elapsed >= Duration::from_millis(half_timeout_ms.saturating_sub(20)));
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout took too long: {elapsed:?}"
    );
    let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
    let _ = client.join();
}

/// (b) Bounded concurrent connections > 1 with flood test.
#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe concurrency/flood test; requires Windows admin runner"]
fn real_pipe_bounded_concurrent_connections_and_flood() {
    use aegis_service::ipc::server::{
        run_named_pipe_server_concurrent_with_ready, PipeServerConfig,
    };
    use aegis_service::service::{InMemoryDetectionStore, ServiceHost};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[derive(Debug, Default)]
    struct Noop;
    impl aegis_service::service::QuarantineStoreApi for Noop {
        fn quarantine_candidate(
            &mut self,
            _candidate: &aegis_quarantine::QuarantineCandidate,
        ) -> Result<String, aegis_quarantine::QuarantineError> {
            Err(aegis_quarantine::QuarantineError::NotEligible(
                "noop".to_owned(),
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

    let name = format!(r"\\.\pipe\aegis-m3-flood-{}", std::process::id());
    let host = Arc::new(Mutex::new(ServiceHost::new(
        InMemoryDetectionStore::new(),
        Noop,
    )));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ready = Arc::new(AtomicUsize::new(0));
    let cfg = PipeServerConfig {
        pipe_name: name.clone(),
        max_instances: 2,
        max_frame_bytes: 1024 * 1024,
        max_requests_per_connection: 2,
        rate_window_ms: 10_000,
        connection_deadline_ms: 2_000,
        read_timeout_ms: 500,
    };
    let stop2 = stop.clone();
    let host2 = host.clone();
    let ready2 = ready.clone();
    let mut srv = Some(std::thread::spawn(move || {
        run_named_pipe_server_concurrent_with_ready(host2, cfg, stop2, Some(ready2))
    }));

    // Deterministic readiness: wait until both instances are created (or timeout / server error).
    let deadline = Instant::now() + Duration::from_secs(5);
    while ready.load(Ordering::SeqCst) < 2 {
        if srv.as_ref().expect("srv").is_finished() {
            let res = srv.take().unwrap().join().expect("server thread panicked");
            panic!(
                "server exited before readiness: {res:?}; ready={}",
                ready.load(Ordering::SeqCst)
            );
        }
        assert!(
            Instant::now() < deadline,
            "server instances did not become ready; ready={}; srv_finished={}",
            ready.load(Ordering::SeqCst),
            srv.as_ref().expect("srv").is_finished()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Flood: many clients connect/send valid ping. Some may fail due to bounded instances; none should hang server.
    let ok_count = Arc::new(AtomicUsize::new(0));
    let err_samples: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handles = vec![];
    for i in 0..12u64 {
        let name = name.clone();
        let ok_count = ok_count.clone();
        let err_samples = err_samples.clone();
        handles.push(std::thread::spawn(move || {
            // Retry with WaitNamedPipe on ERROR_PIPE_BUSY to handle bounded instances.
            let mut c = None;
            for _ in 0..40 {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&name)
                {
                    Ok(f) => {
                        c = Some(f);
                        break;
                    }
                    Err(e) => {
                        let code = e.raw_os_error().unwrap_or(0);
                        if code == 231 {
                            // ERROR_PIPE_BUSY
                            let _ = aegis_common::win32_pipe::wait_named_pipe(&name, 200);
                        }
                        let mut s = err_samples.lock().unwrap();
                        if s.len() < 12 {
                            s.push(format!("open err os={code} kind={:?}", e.kind()));
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
            }
            let Some(mut c) = c else {
                return;
            };
            let req = format!(
                r#"{{"protocol_version":1,"request_id":{},"op":{{"type":"ping"}}}}"#,
                i + 1
            );
            let mut frame = Vec::new();
            frame.extend_from_slice(&(req.len() as u32).to_le_bytes());
            frame.extend_from_slice(req.as_bytes());
            use std::io::{Read, Write};
            if let Err(e) = c.write_all(&frame) {
                let mut s = err_samples.lock().unwrap();
                if s.len() < 12 {
                    s.push(format!(
                        "write err os={} kind={:?}",
                        e.raw_os_error().unwrap_or(0),
                        e.kind()
                    ));
                }
                return;
            }
            let _ = c.flush();
            let mut len = [0u8; 4];
            if let Err(e) = c.read_exact(&mut len) {
                let mut s = err_samples.lock().unwrap();
                if s.len() < 12 {
                    s.push(format!(
                        "read-len err os={} kind={:?}",
                        e.raw_os_error().unwrap_or(0),
                        e.kind()
                    ));
                }
                return;
            }
            let n = u32::from_le_bytes(len) as usize;
            if n > 1024 * 1024 {
                let mut s = err_samples.lock().unwrap();
                if s.len() < 12 {
                    s.push(format!("bad frame len {n}"));
                }
                return;
            }
            let mut body = vec![0u8; n];
            if let Err(e) = c.read_exact(&mut body) {
                let mut s = err_samples.lock().unwrap();
                if s.len() < 12 {
                    s.push(format!(
                        "read-body err os={} kind={:?}",
                        e.raw_os_error().unwrap_or(0),
                        e.kind()
                    ));
                }
                return;
            }
            let body = String::from_utf8_lossy(&body).to_string();
            if body.contains("\"ok\"") || body.contains("Pong") || body.contains("pong") {
                ok_count.fetch_add(1, Ordering::Relaxed);
            } else {
                let mut s = err_samples.lock().unwrap();
                if s.len() < 12 {
                    s.push(format!("unexpected body: {body}"));
                }
            }
        }));
        std::thread::sleep(Duration::from_millis(10));
    }
    for h in handles {
        let _ = h.join();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    // Unblock ConnectNamedPipe on all instances: workers may loop back to accept.
    let name2 = name.clone();
    let unblock = std::thread::spawn(move || {
        for _ in 0..60 {
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name2);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
    let srv_res = srv
        .take()
        .expect("srv join")
        .join()
        .expect("server thread panicked");
    let _ = unblock.join();
    let ok = ok_count.load(Ordering::Relaxed);
    let errs = err_samples.lock().unwrap().clone();
    if let Err(e) = &srv_res {
        // Server create/connect failure is a real bug; surface it.
        panic!("server failed: {e}; successful connections={ok}; sample client errors: {errs:?}");
    }
    assert!(
        ok >= 2,
        "expected at least some successful bounded connections, got {ok}; sample errors: {errs:?}"
    );
}

/// (c) Real-token DACL/auth: non-admin caller token is denied by pipe DACL.
#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe DACL non-admin token test; requires Windows admin runner"]
fn real_pipe_dacl_denies_non_admin_token() {
    let name = format!(r"\\.\pipe\aegis-m3-dacl-{}", std::process::id());
    let _server = aegis_common::win32_pipe::create_pipe_server(&name, 1, 64 * 1024, 64 * 1024)
        .expect("create pipe");
    // No server connect needed: DACL is enforced at CreateFile/open time.
    let token = aegis_common::win32_pipe::create_restricted_non_admin_current_process_token()
        .expect("create restricted token");
    aegis_common::win32_pipe::impersonate_token(&token).expect("impersonate");
    let res = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&name);
    let _ = aegis_common::win32_pipe::revert_impersonation();
    match res {
        Err(e) => {
            // Access denied is expected.
            assert!(
                e.raw_os_error() == Some(5)
                    || format!("{e}").to_lowercase().contains("denied")
                    || format!("{e}").to_lowercase().contains("access"),
                "expected access denied, got {e}"
            );
        }
        Ok(_) => {
            // If runner is not elevated-admin in the expected way, restricted token may still have access.
            // This means the test environment cannot prove DACL denial; fail loudly so we don't imply it passed.
            panic!("restricted non-admin token was able to connect; DACL denial not proven on this runner");
        }
    }
}

/// Squatter/pre-existing pipe name is refused (FILE_FLAG_FIRST_PIPE_INSTANCE).
#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe squatter test; requires Windows"]
fn real_pipe_squatted_name_refused_at_startup() {
    let name = format!(r"\\.\pipe\aegis-m3-squat-{}", std::process::id());
    // Squatter creates the name first (no FILE_FLAG_FIRST_PIPE_INSTANCE). Same max_instances
    // so the name exists in the same namespace slot.
    let _squatter = aegis_common::win32_pipe::create_pipe_server_instance(
        &name,
        2,
        64 * 1024,
        64 * 1024,
        false,
    )
    .expect("squatter creates instance");
    // Our server uses FILE_FLAG_FIRST_PIPE_INSTANCE on its first instance and must refuse.
    let err = match aegis_common::win32_pipe::create_pipe_server(&name, 2, 64 * 1024, 64 * 1024) {
        Ok(_) => panic!("server must refuse pre-existing pipe name"),
        Err(e) => e,
    };
    let code = err.raw_os_error().unwrap_or(0);
    // ERROR_ACCESS_DENIED (5) when FILE_FLAG_FIRST_PIPE_INSTANCE is set but name exists,
    // or ERROR_ALREADY_EXISTS (183) depending on path; either is a refusal (no bind).
    assert!(
        code == 5
            || code == 183
            || err.kind() == std::io::ErrorKind::PermissionDenied
            || err.kind() == std::io::ErrorKind::AlreadyExists,
        "expected squatted-name refusal (access denied/already exists), got os_error={code} kind={:?} err={err}",
        err.kind()
    );
}

#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe max_instances config behavior test; requires Windows admin runner"]
fn real_pipe_max_instances_config_changes_behavior() {
    use aegis_service::ipc::server::{
        run_named_pipe_server_concurrent_with_ready, PipeServerConfig,
    };
    use aegis_service::service::{InMemoryDetectionStore, ServiceHost};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[derive(Debug, Default)]
    struct Noop;
    impl aegis_service::service::QuarantineStoreApi for Noop {
        fn quarantine_candidate(
            &mut self,
            _candidate: &aegis_quarantine::QuarantineCandidate,
        ) -> Result<String, aegis_quarantine::QuarantineError> {
            Err(aegis_quarantine::QuarantineError::NotEligible(
                "noop".to_owned(),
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

    fn try_connect(name: &str) -> Result<std::fs::File, i32> {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
        {
            Ok(f) => Ok(f),
            Err(e) => Err(e.raw_os_error().unwrap_or(-1)),
        }
    }

    fn run_case(max_instances: u32) -> (bool, bool) {
        let name = format!(
            r"\\.\pipe\aegis-m3-maxinst-{max_instances}-{}",
            std::process::id()
        );
        let host = Arc::new(Mutex::new(ServiceHost::new(
            InMemoryDetectionStore::new(),
            Noop,
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicUsize::new(0));
        let cfg = PipeServerConfig {
            pipe_name: name.clone(),
            max_instances,
            max_frame_bytes: 1024 * 1024,
            max_requests_per_connection: 8,
            rate_window_ms: 10_000,
            connection_deadline_ms: 2_000,
            read_timeout_ms: 500,
        };
        let stop2 = stop.clone();
        let host2 = host.clone();
        let ready2 = ready.clone();
        let srv = std::thread::spawn(move || {
            run_named_pipe_server_concurrent_with_ready(host2, cfg, stop2, Some(ready2))
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while ready.load(Ordering::SeqCst) < max_instances as usize {
            assert!(Instant::now() < deadline, "server not ready");
            if srv.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // first connect should succeed
        let c1 = try_connect(&name);
        let c1_ok = c1.is_ok();
        // second connect attempt: with max_instances=1 should get pipe busy/unavailable; with 2 should succeed.
        let c2 = try_connect(&name);
        let c2_ok = c2.is_ok();
        drop(c1);
        drop(c2);
        stop.store(true, Ordering::SeqCst);
        // Unblock server: connect a dummy client if needed
        let _ = try_connect(&name);
        let _ = srv.join();
        (c1_ok, c2_ok)
    }

    let (one_c1, one_c2) = run_case(1);
    let (two_c1, two_c2) = run_case(2);
    assert!(one_c1, "max_instances=1 must accept first client");
    assert!(
        !one_c2,
        "max_instances=1 must refuse/block second concurrent client"
    );
    assert!(two_c1, "max_instances=2 must accept first client");
    assert!(
        two_c2,
        "max_instances=2 must accept second concurrent client"
    );
}

#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_max_instances_config_changes_behavior() {
    eprintln!("windows-only");
}

#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_rejects_unauthorized_and_accepts_admin() {
    eprintln!("windows-only");
}
#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_stalled_client_times_out_no_lingering_reader() {
    eprintln!("windows-only");
}
#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_bounded_concurrent_connections_and_flood() {
    eprintln!("windows-only");
}
#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_dacl_denies_non_admin_token() {
    eprintln!("windows-only");
}
#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_squatted_name_refused_at_startup() {
    eprintln!("windows-only");
}
