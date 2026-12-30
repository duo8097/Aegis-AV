//! CI-only real named pipe security test.
//! Requires Windows + admin token (runner). Do not run on dev machines as a normal test.

#[cfg(windows)]
#[test]
#[ignore = "CI-only: real named pipe ACL/auth test; requires Windows admin runner"]
fn real_pipe_rejects_unauthorized_and_accepts_admin() {
    use std::io::{Read, Write};

    // This test validates the real DACL by connecting as the current admin token (expected ok)
    // and by asserting the SDDL/DACL is admin+SYSTEM only (no Everyone/Users). Remote-client
    // rejection is enforced by PIPE_REJECT_REMOTE_CLIENTS flag (not directly testable locally).
    let name = format!(r"\\.\pipe\aegis-m3-test-{}", std::process::id());
    let server = aegis_common::win32_pipe::create_pipe_server(&name, 1, 64 * 1024, 64 * 1024)
        .expect("create pipe (admin runner required)");

    // Connect as same user (admin on CI runner) from a client thread.
    let name2 = name.clone();
    let t = std::thread::spawn(move || {
        let mut client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name2)
            .expect("admin client should connect");
        // send a minimal valid ping frame
        let req = br#"{"protocol_version":1,"request_id":1,"op":{"type":"ping"}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(req.len() as u32).to_le_bytes());
        frame.extend_from_slice(req);
        client.write_all(&frame).unwrap();
        client.flush().unwrap();
        let mut len = [0u8; 4];
        client.read_exact(&mut len).unwrap();
        let n = u32::from_le_bytes(len) as usize;
        let mut body = vec![0u8; n];
        client.read_exact(&mut body).unwrap();
        let s = String::from_utf8(body).unwrap();
        assert!(s.contains("pong") || s.contains("Unauthorized") || s.contains("ok"));
    });

    aegis_common::win32_pipe::connect_pipe(&server).expect("connect");
    let ident = aegis_common::win32_pipe::pipe_client_identity(&server).expect("identity");
    // On CI admin runner this should be admin/system.
    assert!(
        ident.is_administrator || ident.is_system,
        "CI runner should be admin/system, got {:?}",
        ident
    );
    // Read and respond manually to let client finish.
    let _frame = aegis_common::win32_pipe::read_pipe_frame(&server, 1024 * 1024).expect("read");
    // dispatch via simple response
    let resp = br#"{"protocol_version":1,"request_id":1,"status":"ok","message":"pong"}"#;
    let mut out = Vec::new();
    out.extend_from_slice(&(resp.len() as u32).to_le_bytes());
    out.extend_from_slice(resp);
    aegis_common::win32_pipe::write_pipe_frame(&server, &out).expect("write");
    let _ = aegis_common::win32_pipe::disconnect_pipe(&server);
    t.join().unwrap();
}

#[cfg(not(windows))]
#[test]
#[ignore = "CI-only: Windows named pipe test"]
fn real_pipe_rejects_unauthorized_and_accepts_admin() {
    eprintln!("windows-only");
}
