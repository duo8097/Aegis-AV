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
    let name = format!(r"\\.\pipe\aegis-m3-stall-{}", std::process::id());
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
        Duration::from_millis(200),
    )
    .expect_err("stalled client must timeout");
    let elapsed = start.elapsed();
    assert!(err.contains("timeout"), "expected timeout, got: {err}");
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout took too long: {elapsed:?}"
    );
    let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
    let _ = client.join();

    // Half-frame case: send length prefix indicating body but send no body.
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
        Duration::from_millis(200),
    )
    .expect_err("half frame must timeout");
    let elapsed = start.elapsed();
    assert!(err.contains("timeout"), "expected timeout, got: {err}");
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
    use aegis_service::ipc::server::{run_named_pipe_server_concurrent, PipeServerConfig};
    use aegis_service::service::{InMemoryDetectionStore, ServiceHost};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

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
    let srv = std::thread::spawn(move || run_named_pipe_server_concurrent(host2, cfg, stop2));

    // Flood: many clients connect/send valid ping. Some may fail due to bounded instances; none should hang server.
    let ok_count = Arc::new(AtomicUsize::new(0));
    let mut handles = vec![];
    for i in 0..12u64 {
        let name = name.clone();
        let ok_count = ok_count.clone();
        handles.push(std::thread::spawn(move || {
            let mut c = match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name)
            {
                Ok(c) => c,
                Err(_) => return,
            };
            let req = format!(
                r#"{{"protocol_version":1,"request_id":{},"op":{{"type":"ping"}}}}"#,
                i + 1
            );
            let mut frame = Vec::new();
            frame.extend_from_slice(&(req.len() as u32).to_le_bytes());
            frame.extend_from_slice(req.as_bytes());
            use std::io::{Read, Write};
            if c.write_all(&frame).is_err() {
                return;
            }
            let _ = c.flush();
            let mut len = [0u8; 4];
            if c.read_exact(&mut len).is_err() {
                return;
            }
            let n = u32::from_le_bytes(len) as usize;
            let mut body = vec![0u8; n];
            if c.read_exact(&mut body).is_err() {
                return;
            }
            if String::from_utf8_lossy(&body).contains("\"ok\"")
                || String::from_utf8_lossy(&body).contains("Pong")
                || String::from_utf8_lossy(&body).contains("pong")
            {
                ok_count.fetch_add(1, Ordering::Relaxed);
            }
        }));
        std::thread::sleep(Duration::from_millis(20));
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
    let _ = srv.join();
    let _ = unblock.join();
    assert!(
        ok_count.load(Ordering::Relaxed) >= 2,
        "expected at least some successful bounded connections, got {}",
        ok_count.load(Ordering::Relaxed)
    );
}

/// (c) Real-token DACL/auth: non-admin caller token is denied by pipe DACL.
#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe DACL non-admin token test; requires Windows admin runner"]
fn real_pipe_dacl_denies_non_admin_token() {
    let name = format!(r"\\.\pipe\aegis-m3-dacl-{}", std::process::id());
    let server = aegis_common::win32_pipe::create_pipe_server(&name, 1, 64 * 1024, 64 * 1024)
        .expect("create pipe");
    let name2 = name.clone();
    let client = std::thread::spawn(move || {
        // Create a restricted token that removes admin group and disables max privileges.
        let token = aegis_common::win32_pipe::create_restricted_non_admin_current_process_token()
            .expect("create restricted token");
        aegis_common::win32_pipe::impersonate_token(&token).expect("impersonate");
        let res = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name2);
        let _ = aegis_common::win32_pipe::revert_impersonation();
        res
    });
    // Accept in background so client open can proceed.
    let srv = std::thread::spawn(move || {
        let _ = aegis_common::win32_pipe::connect_pipe(&server);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
    });
    let res = client.join().unwrap();
    let _ = srv.join();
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
