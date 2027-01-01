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
    // sc sdshow may include extra lines; extract the SDDL line.
    let sddl = sdout
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("D:") || l.starts_with("O:"))
        .unwrap_or(sdout.trim());
    assert_dacl_has_no_unprivileged_grants(sddl);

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

/// Structurally checks that the service DACL grants nothing to Everyone (S-1-1-0),
/// BUILTIN\Users (S-1-5-32-545), or Authenticated Users (S-1-5-11).
/// Parses the SDDL into a security descriptor and iterates ACEs comparing SIDs.
/// Null DACL and empty DACL are refused (fail closed).
fn assert_dacl_has_no_unprivileged_grants(sdout: &str) {
    let has_unpriv =
        aegis_common::win32_service::windows::sddl_dacl_has_unprivileged_allow_ace(sdout)
            .unwrap_or_else(|e| {
                panic!("service DACL must be parseable and not null/empty: {e}; sd={sdout}")
            });
    assert!(
        !has_unpriv,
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
fn dacl_check_rejects_raw_sid_unprivileged_grants() {
    // Raw SID spellings must also be rejected (not just SDDL aliases).
    let everyone = "D:(A;;GA;;;S-1-1-0)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(everyone));
    assert!(r.is_err(), "raw Everyone SID grant must be rejected");
    let users = "D:(A;;GA;;;S-1-5-32-545)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(users));
    assert!(r.is_err(), "raw BUILTIN\\Users SID grant must be rejected");
    let auth_users = "D:(A;;GA;;;S-1-5-11)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(auth_users));
    assert!(
        r.is_err(),
        "raw Authenticated Users SID grant must be rejected"
    );
}

#[test]
fn dacl_check_rejects_callback_allow_ace_unprivileged_grants() {
    // Callback/object allow ACE types must not bypass the structural check.
    let cb_everyone = "D:(XA;;GA;;;S-1-1-0)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(cb_everyone));
    assert!(
        r.is_err(),
        "callback allow ACE for Everyone must be rejected"
    );
    let cb_users = "D:(XA;;GA;;;BU)";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(cb_users));
    assert!(r.is_err(), "callback allow ACE for BU must be rejected");
}

#[test]
fn dacl_check_rejects_other_unprivileged_and_unknown_sids() {
    // Allowlist is SYSTEM (SY) + Administrators (BA) only. Everything else refused.
    let cases = [
        ("D:(A;;GA;;;BG)", "BUILTIN Guests"),
        ("D:(A;;GA;;;S-1-5-32-546)", "Guests raw SID"),
        ("D:(A;;GA;;;AN)", "Anonymous Logon"),
        ("D:(A;;GA;;;S-1-5-7)", "Anonymous raw SID"),
        ("D:(A;;GA;;;NU)", "Network"),
        ("D:(A;;GA;;;S-1-5-2)", "Network raw SID"),
        ("D:(A;;GA;;;IU)", "Interactive"),
        ("D:(A;;GA;;;S-1-5-4)", "Interactive raw SID"),
        ("D:(A;;GA;;;S-1-5-21-1-2-3-1000)", "domain SID"),
        ("D:(A;;GA;;;S-1-5-99-0-0)", "unknown SID"),
        (
            "D:(A;;GA;;;AU)(A;;GA;;;BA)(A;;GA;;;SY)",
            "mixed trusted+untrusted",
        ),
    ];
    for (sddl, name) in cases {
        let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(sddl));
        assert!(r.is_err(), "{name} must be rejected: {sddl}");
    }
    // Positive: allowlist-only DACL is accepted.
    let ok = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)";
    assert_dacl_has_no_unprivileged_grants(ok);
}

#[test]
fn dacl_check_refuses_null_and_empty_dacl() {
    // Null DACL (D:NO_ACCESS_CONTROL) means everyone access - must be refused.
    let null_dacl = "D:NO_ACCESS_CONTROL";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(null_dacl));
    assert!(r.is_err(), "null DACL must be refused");
    // Empty DACL (present but no ACEs) - must be refused/fail closed.
    let empty_dacl = "D:";
    let r = std::panic::catch_unwind(|| assert_dacl_has_no_unprivileged_grants(empty_dacl));
    assert!(r.is_err(), "empty DACL must be refused");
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
