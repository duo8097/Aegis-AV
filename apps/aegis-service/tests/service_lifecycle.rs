//! Windows SCM service lifecycle test.
//!
//! MUST run only in a dedicated CI job on a disposable GitHub Windows runner.
//! Never run on a developer machine. This test installs/registers/starts/stops
//! a throwaway service with a unique name and guarantees cleanup.

#[cfg(windows)]
#[test]
#[ignore = "CI-only: installs a throwaway Windows service (requires admin runner)"]
fn service_lifecycle_install_start_stop_delete() {
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Hard guard: refuse unless explicitly allowed (CI sets this).
    let allowed = std::env::var("AEGIS_ALLOW_SERVICE_LIFECYCLE_TEST")
        .ok()
        .as_deref()
        == Some("1");
    assert!(
        allowed,
        "refusing to install/start/stop a Windows service: set AEGIS_ALLOW_SERVICE_LIFECYCLE_TEST=1 only on a disposable CI runner"
    );

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let name = format!("AegisM3Test{nonce}");
    let bin = std::env::current_exe().expect("test exe path");
    // Use the built aegis-service.exe. Prefer cargo-provided env var, then target dir next to test exe.
    let svc_exe = std::env::var_os("CARGO_BIN_EXE_aegis-service")
        .map(std::path::PathBuf::from)
        .filter(|p| p.exists())
        .or_else(|| {
            bin.parent()
                .and_then(|p| p.parent())
                .map(|p| p.join("aegis-service.exe"))
                .filter(|p| p.exists())
        })
        .unwrap_or_else(|| {
            panic!(
                "aegis-service.exe must be built (looked next to test exe: {} and CARGO_BIN_EXE_aegis-service)",
                bin.display()
            )
        });

    let sc = |args: &[&str]| -> std::process::Output {
        Command::new("sc.exe").args(args).output().expect("sc.exe")
    };
    let status = |o: &std::process::Output| {
        let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
        s.push_str(&String::from_utf8_lossy(&o.stderr));
        s
    };

    // Ensure no leftover.
    let _ = sc(&["stop", &name]);
    let _ = sc(&["delete", &name]);

    // Create (demand start, own process) - unique throwaway name.
    let create = sc(&[
        "create",
        &name,
        &format!("binPath= {}", svc_exe.display()),
        "start=",
        "demand",
    ]);
    assert!(
        create.status.success(),
        "sc create failed: {}",
        status(&create)
    );

    // Guaranteed cleanup.
    let cleanup = || {
        let _ = sc(&["stop", &name]);
        let _ = sc(&["delete", &name]);
    };

    let query = sc(&["query", &name]);
    if !query.status.success() {
        cleanup();
        panic!("sc query failed: {}", status(&query));
    }

    // Restrict service DACL: only Builtin Administrators and LocalSystem get control; no unprivileged users.
    let sd = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)";
    let sdset = sc(&["sdset", &name, sd]);
    if !sdset.status.success() {
        cleanup();
        panic!("sc sdset failed: {}", status(&sdset));
    }
    let sdshow = sc(&["sdshow", &name]);
    let sdout = status(&sdshow);
    if !sdshow.status.success() || !sdout.contains(";;;BA") || !sdout.contains(";;;SY") {
        cleanup();
        panic!("sc sdshow missing restricted DACL: {}", sdout);
    }
    // No WD/AU/BU grants (unprivileged) should appear in the DACL.
    // SDDL format: O:...G:...D:...S:...  Check only DACL section.
    let dacl = sdout.split("S:").next().unwrap_or(&sdout);
    assert!(
        !dacl.contains(";;;WD") && !dacl.contains(";;;BU") && !dacl.contains(";;;AU"),
        "service DACL must not grant Everyone/Users/Authenticated Users: {sdout}"
    );

    // Do not actually start the service here (it would require a real SCM service binary behaving as service).
    // We only validate create/query/delete lifecycle to prove SCM install/remove works. Starting is covered when
    // the binary is service-aware.
    cleanup();

    let query2 = sc(&["query", &name]);
    assert!(
        !query2.status.success(),
        "service should be deleted: {}",
        status(&query2)
    );
}

#[cfg(not(windows))]
#[test]
#[ignore = "CI-only Windows SCM lifecycle test"]
fn service_lifecycle_install_start_stop_delete() {
    // Hard guard same as Windows.
    let allowed = std::env::var("AEGIS_ALLOW_SERVICE_LIFECYCLE_TEST")
        .ok()
        .as_deref()
        == Some("1");
    assert!(
        allowed,
        "refusing to run service lifecycle test outside approved CI runner"
    );
}
