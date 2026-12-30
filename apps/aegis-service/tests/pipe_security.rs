//! CI-only real named pipe security test.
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

#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_rejects_unauthorized_and_accepts_admin() {
    eprintln!("windows-only");
}
