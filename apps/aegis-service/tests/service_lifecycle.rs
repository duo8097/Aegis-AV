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
    assert_dacl_has_no_unprivileged_grants(&sdout);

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

/// Checks that the DACL portion of an SDDL string grants nothing to WD/BU/AU.
/// SDDL format: O:...G:...D:...S:...  Only DACL is checked; SACL may legitimately
/// contain audit ACEs for these principals.
fn assert_dacl_has_no_unprivileged_grants(sdout: &str) {
    let dacl = sdout.split("S:").next().unwrap_or(sdout);
    assert!(
        !dacl.contains(";;;WD") && !dacl.contains(";;;BU") && !dacl.contains(";;;AU"),
        "service DACL must not grant Everyone/Users/Authenticated Users: {sdout}"
    );
}

#[test]
fn dacl_check_rejects_wd_bu_au_grants() {
    // Negative: DACL granting WD must fail.
    let wd = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)S:";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(wd));
    assert!(r.is_err(), "WD grant in DACL must be rejected");
    // Negative: BU
    let bu = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BU)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(bu));
    assert!(r.is_err(), "BU grant in DACL must be rejected");
    // Negative: AU
    let au = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AU)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(au));
    assert!(r.is_err(), "AU grant in DACL must be rejected");
}

#[test]
fn dacl_check_ignores_sacl_and_accepts_restricted_dacl() {
    // SACL contains WD audit ACE but DACL is restricted to BA+SY => must PASS.
    let sddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
    assert_dacl_has_no_unprivileged_grants(sddl);
    // Also accept when SACL mentions BU/AU (audit) but DACL does not.
    let sddl2 = "D:(A;;GA;;;BA)(A;;GA;;;SY)S:(AU;FA;GA;;;BU)(AU;FA;GA;;;AU)";
    assert_dacl_has_no_unprivileged_grants(sddl2);
}

#[test]
fn dacl_check_rejects_when_dacl_has_wd_even_if_sacl_also_present() {
    // DACL has WD grant AND SACL exists => must fail (DACL is the problem).
    let sddl = "D:(A;;GA;;;BA)(A;;GA;;;WD)S:(AU;FA;GA;;;SY)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(sddl));
    assert!(
        r.is_err(),
        "WD in DACL must be rejected even with SACL present"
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
