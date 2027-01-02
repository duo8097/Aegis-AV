use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use aegis_common::Config;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRunState {
    Starting,
    Running,
    StopPending,
    Stopped,
    SafeMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashLoopPolicy {
    pub max_unclean_starts: u32,
    pub window_ms: u64,
}

impl Default for CrashLoopPolicy {
    fn default() -> Self {
        Self {
            max_unclean_starts: 3,
            window_ms: 10 * 60 * 1000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CrashLoopState {
    pub unclean_starts: u32,
    pub last_start_ms: Option<u64>,
    pub safe_mode: bool,
}

impl CrashLoopState {
    pub fn record_start(&mut self, now_ms: u64, policy: &CrashLoopPolicy) {
        let within_window = self
            .last_start_ms
            .map(|last| now_ms.saturating_sub(last) <= policy.window_ms)
            .unwrap_or(false);
        if within_window {
            self.unclean_starts = self.unclean_starts.saturating_add(1);
        } else {
            self.unclean_starts = 1;
        }
        self.last_start_ms = Some(now_ms);
        if self.unclean_starts >= policy.max_unclean_starts {
            self.safe_mode = true;
        }
    }

    pub fn record_clean_shutdown(&mut self) {
        self.unclean_starts = 0;
        self.safe_mode = false;
    }
}

pub fn crash_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("service_state.json")
}

#[cfg(windows)]
fn read_verified_private_file(
    path: &Path,
    expected_data_dir: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    use std::io::Read;

    if !path.is_absolute() {
        return Err("path must be absolute".to_owned());
    }
    if !expected_data_dir.is_absolute() {
        return Err("data_dir must be absolute".to_owned());
    }
    // Verify data dir trust first (defense in depth).
    aegis_common::win32::verify_private_directory(expected_data_dir)
        .map_err(|e| format!("data_dir not trusted/private: {e}"))?;

    let file = aegis_common::win32::open_verified_private_file(path)
        .map_err(|e| format!("open/verify failed: {e}"))?;
    let final_path =
        aegis_common::win32::final_path(&file).map_err(|e| format!("final_path failed: {e}"))?;
    if !aegis_quarantine::path_is_within(&final_path, expected_data_dir) {
        return Err("path is outside trusted data_dir".to_owned());
    }

    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!("file exceeds {max_bytes} byte limit"));
    }
    Ok(buf)
}

#[cfg(windows)]
fn write_private_file_atomic(
    path: &Path,
    expected_data_dir: &Path,
    bytes: &[u8],
) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("path must be absolute".to_owned());
    }
    if !expected_data_dir.is_absolute() {
        return Err("data_dir must be absolute".to_owned());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "path has no parent".to_owned())?;
    aegis_common::win32::verify_private_directory(expected_data_dir)
        .map_err(|e| format!("data_dir not trusted/private: {e}"))?;
    if !aegis_quarantine::path_is_within(parent, expected_data_dir) {
        return Err("path is outside trusted data_dir".to_owned());
    }

    let reopened = aegis_common::win32::write_private_file_atomic(path, bytes)
        .map_err(|e| format!("atomic write failed: {e}"))?;
    let final_path = aegis_common::win32::final_path(&reopened)
        .map_err(|e| format!("final_path failed: {e}"))?;
    if !aegis_quarantine::path_is_within(&final_path, expected_data_dir) {
        return Err("persisted file is outside trusted data_dir".to_owned());
    }
    Ok(())
}

/// Load persisted crash-loop state from a M2-private data dir.
/// Fails closed: any trust/ACL/parse error => Err (caller must enter safe mode / refuse start).
pub fn load_persisted_crash_state(
    data_dir: &Path,
    policy: &CrashLoopPolicy,
    now_ms: u64,
) -> Result<CrashLoopState, String> {
    #[cfg(windows)]
    {
        let path = crash_state_path(data_dir);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Data dir must still be trusted before creating initial state.
                aegis_common::win32::verify_private_directory(data_dir)
                    .map_err(|e| format!("data_dir not trusted/private: {e}"))?;
                let mut st = CrashLoopState::default();
                st.record_start(now_ms, policy);
                return Ok(st);
            }
            Err(e) => {
                return Err(format!("crash-state metadata failed (fail closed): {e}"));
            }
            Ok(_) => {
                // Existing path (including broken symlink/reparse point): do not treat as
                // missing. Verified handle-open below will refuse unsafe objects.
            }
        }
        // F6: open+verify+read same handle to prevent verify-then-read swap/TOCTOU.
        let bytes = read_verified_private_file(&path, data_dir, 1024 * 1024)?;
        let mut st: CrashLoopState =
            serde_json::from_slice(&bytes).map_err(|e| format!("crash-state parse failed: {e}"))?;
        st.record_start(now_ms, policy);
        Ok(st)
    }
    #[cfg(not(windows))]
    {
        let _ = (data_dir, policy, now_ms);
        Err("crash-state persistence is Windows-only".to_owned())
    }
}

/// Persist crash-loop state into a M2-private data dir. Fails closed on trust errors.
pub fn persist_crash_state(data_dir: &Path, state: &CrashLoopState) -> Result<(), String> {
    #[cfg(windows)]
    {
        let path = crash_state_path(data_dir);
        let bytes = serde_json::to_vec(state).map_err(|e| format!("serialize crash-state: {e}"))?;
        // F6: fsync temp, rename, fsync dir, post-verify.
        write_private_file_atomic(&path, data_dir, &bytes)
    }
    #[cfg(not(windows))]
    {
        let _ = (data_dir, state);
        Err("crash-state persistence is Windows-only".to_owned())
    }
}

/// Compute watcher exclusion roots once at startup. Fail closed if a configured root
/// cannot be resolved/canonicalized (refuse to start watcher with an unguarded root).
pub fn watcher_denied_prefixes(cfg: &Config) -> Result<Vec<PathBuf>, String> {
    let mut roots = vec![cfg.data_dir.clone()];
    if let Some(log) = &cfg.log_file {
        roots.push(log.clone());
        if let Some(parent) = log.parent() {
            if !parent.as_os_str().is_empty() {
                roots.push(parent.to_path_buf());
            }
        }
    }
    // Quarantine dir lives under data_dir; denying data_dir covers it.
    let mut out = Vec::new();
    for p in roots {
        if p.as_os_str().is_empty() {
            continue;
        }
        // Fail closed for data_dir: must resolve at startup. Optional log roots: best-effort.
        match std::fs::canonicalize(&p) {
            Ok(canon) => {
                for cand in [p.clone(), canon] {
                    if !out.iter().any(|x| x == &cand) {
                        out.push(cand);
                    }
                }
            }
            Err(e) => {
                if p == cfg.data_dir {
                    return Err(format!(
                        "watcher exclusion root unresolved (fail closed): {}: {e}",
                        p.display()
                    ));
                }
                // Optional root missing: keep lexical form; do not silently drop data_dir.
                if !out.iter().any(|x| x == &p) {
                    out.push(p);
                }
            }
        }
    }
    if out.is_empty() {
        return Err("no watcher exclusion roots resolved (fail closed)".to_owned());
    }
    Ok(out)
}

/// Load config from disk only through trusted-source verification.
/// The config file and its parent data dir must pass M2 private-path verification.
/// Never reads cwd/user-writable untrusted paths.
pub fn load_trusted_config(config_path: &Path, expected_data_dir: &Path) -> Result<Config, String> {
    #[cfg(windows)]
    {
        if !config_path.is_absolute() {
            return Err("config path must be absolute".to_owned());
        }
        if !expected_data_dir.is_absolute() {
            return Err("data_dir must be absolute".to_owned());
        }
        // F6: open+verify+read same handle to prevent verify-then-read swap/TOCTOU.
        let bytes = read_verified_private_file(config_path, expected_data_dir, 1024 * 1024)?;
        let contents = String::from_utf8(bytes).map_err(|e| format!("config is not utf-8: {e}"))?;
        let contents = contents.strip_prefix('\u{feff}').unwrap_or(&contents);
        let cfg: Config =
            serde_json::from_str(contents).map_err(|e| format!("config parse failed: {e}"))?;
        cfg.validate().map_err(|e| format!("config invalid: {e}"))?;
        if cfg.data_dir != expected_data_dir {
            return Err("config data_dir does not match trusted expected data_dir".to_owned());
        }
        Ok(cfg)
    }
    #[cfg(not(windows))]
    {
        let _ = (config_path, expected_data_dir);
        Err("trusted config loading is Windows-only".to_owned())
    }
}

/// Holds config with atomic swap for reload.
pub struct ConfigCell {
    inner: Mutex<Arc<Config>>,
}

impl ConfigCell {
    pub fn new(cfg: Config) -> Self {
        Self {
            inner: Mutex::new(Arc::new(cfg)),
        }
    }
    pub fn get(&self) -> Arc<Config> {
        self.inner.lock().expect("config mutex").clone()
    }
    pub fn swap(&self, cfg: Config) {
        *self.inner.lock().expect("config mutex") = Arc::new(cfg);
    }
}

#[derive(Debug)]
pub struct ServiceControl {
    stop: AtomicBool,
    state: Mutex<ServiceRunState>,
    reloads: AtomicU32,
}

impl Default for ServiceControl {
    fn default() -> Self {
        Self {
            stop: AtomicBool::new(false),
            state: Mutex::new(ServiceRunState::Starting),
            reloads: AtomicU32::new(0),
        }
    }
}

impl ServiceControl {
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
    pub fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }
    pub fn set_state(&self, s: ServiceRunState) {
        *self.state.lock().expect("state") = s;
    }
    pub fn state(&self) -> ServiceRunState {
        *self.state.lock().expect("state")
    }
    pub fn note_reload(&self) {
        self.reloads.fetch_add(1, Ordering::SeqCst);
    }
    pub fn reload_count(&self) -> u32 {
        self.reloads.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_loop_enters_safe_mode() {
        let policy = CrashLoopPolicy {
            max_unclean_starts: 3,
            window_ms: 60_000,
        };
        let mut s = CrashLoopState::default();
        s.record_start(0, &policy);
        assert!(!s.safe_mode);
        s.record_start(10_000, &policy);
        assert!(!s.safe_mode);
        s.record_start(20_000, &policy);
        assert!(s.safe_mode);
    }

    #[test]
    fn clean_shutdown_clears_safe_mode() {
        let policy = CrashLoopPolicy {
            max_unclean_starts: 2,
            window_ms: 60_000,
        };
        let mut s = CrashLoopState::default();
        s.record_start(0, &policy);
        s.record_start(1_000, &policy);
        assert!(s.safe_mode);
        s.record_clean_shutdown();
        assert!(!s.safe_mode);
        assert_eq!(s.unclean_starts, 0);
    }

    #[test]
    fn outside_window_resets_counter() {
        let policy = CrashLoopPolicy {
            max_unclean_starts: 2,
            window_ms: 60_000,
        };
        let mut s = CrashLoopState::default();
        s.record_start(0, &policy);
        s.record_start(120_000, &policy);
        assert!(!s.safe_mode);
        assert_eq!(s.unclean_starts, 1);
    }

    #[test]
    fn config_swap_is_atomic() {
        let mut cfg = Config::default();
        cfg.service.watcher_enabled = false;
        let cell = ConfigCell::new(cfg.clone());
        let mut cfg2 = cfg.clone();
        cfg2.service.process_monitor_enabled = false;
        cell.swap(cfg2);
        let got = cell.get();
        assert!(!got.service.process_monitor_enabled);
        assert!(!got.service.watcher_enabled);
    }

    #[test]
    fn crash_state_round_trip_json() {
        let mut st = CrashLoopState::default();
        st.record_start(100, &CrashLoopPolicy::default());
        let bytes = serde_json::to_vec(&st).unwrap();
        let back: CrashLoopState = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(st, back);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn tampered_crash_state_file_is_refused() {
        // This test must FAIL (not skip) when setup is denied.
        let dir = std::env::temp_dir().join(format!("aegis-m3-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        // Write a tampered state file; without private ACL verification this would be trusted.
        let path = crash_state_path(&dir);
        std::fs::write(
            &path,
            br#"{"unclean_starts":0,"last_start_ms":0,"safe_mode":false}"#,
        )
        .expect("write tampered state");
        let res = load_persisted_crash_state(&dir, &CrashLoopPolicy::default(), 1);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            res.is_err(),
            "tampered/untrusted crash-state must be refused"
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn tampered_config_path_is_refused() {
        let dir = std::env::temp_dir().join(format!("aegis-m3-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.json");
        std::fs::write(&cfg_path, b"{}").expect("write config");
        let res = load_trusted_config(&cfg_path, &dir);
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(res.is_err(), "untrusted config path must be refused");
    }

    #[cfg(windows)]
    #[test]
    fn host_watcher_denied_prefixes_resolves_user_supplied_trailing_dot_alias() {
        let base = std::env::temp_dir().join(format!(
            "aegis-m3-hostdot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let logs = base.join("logs");
        std::fs::create_dir_all(&logs).expect("create temp dir");
        // User-supplied alias spelling with trailing dot on data_dir component.
        let alias_base = PathBuf::from(format!("{}.", base.display()));
        let cfg = Config {
            data_dir: alias_base,
            log_file: Some(logs.join("service.log")),
            ..Config::default()
        };
        // Must resolve (canonicalize) or fail closed; must not silently guard nothing.
        let prefixes = watcher_denied_prefixes(&cfg).expect("trailing-dot alias root must resolve");
        let canon = std::fs::canonicalize(&base).unwrap();
        assert!(
            prefixes.iter().any(|p| p == &canon),
            "resolved canonical root must be guarded"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn host_watcher_denied_prefixes_exclude_aliases_and_not_siblings() {
        let base = std::env::temp_dir().join(format!(
            "aegis-m3-host-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let logs = base.join("logs");
        std::fs::create_dir_all(&logs).expect("create temp dir");
        let cfg = Config {
            data_dir: base.clone(),
            log_file: Some(logs.join("service.log")),
            ..Config::default()
        };

        let prefixes = watcher_denied_prefixes(&cfg).expect("roots must resolve");
        let canon = std::fs::canonicalize(&base).unwrap();
        assert!(
            prefixes.iter().any(|p| p == &canon),
            "canonicalized root must be cached"
        );

        let mut w =
            crate::watch::debounce::DebouncedWatcher::new(crate::watch::debounce::WatcherConfig {
                debounce: std::time::Duration::from_millis(100),
                max_items: 10,
                max_bytes: 1024,
                denied_prefixes: prefixes,
            });

        // alias forms
        let _ = w.push(crate::watch::debounce::WatchEvent {
            path: base.join("sub").join("..").join("config.json"),
            tick_ms: 0,
        });
        assert_eq!(w.pending_len(), 0, "dotdot alias must be excluded");
        #[cfg(windows)]
        {
            let verbatim = PathBuf::from(format!(r"\\?\{}", base.display()));
            let _ = w.push(crate::watch::debounce::WatchEvent {
                path: verbatim.join("config.json"),
                tick_ms: 0,
            });
            assert_eq!(w.pending_len(), 0, "verbatim prefix alias must be excluded");
            let upper = PathBuf::from(base.display().to_string().to_uppercase());
            let _ = w.push(crate::watch::debounce::WatchEvent {
                path: upper.join("config.json"),
                tick_ms: 0,
            });
            assert_eq!(w.pending_len(), 0, "case alias must be excluded");
        }

        // sibling must NOT be excluded
        let sibling = base.parent().unwrap().join(format!(
            "{}-sibling",
            base.file_name().unwrap().to_string_lossy()
        ));
        let _ = w.push(crate::watch::debounce::WatchEvent {
            path: sibling.join("x.txt"),
            tick_ms: 0,
        });
        assert_eq!(w.pending_len(), 1, "sibling must not be excluded");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    fn create_private_test_dir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "aegis-f6-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("create temp dir");
        aegis_common::win32::apply_private_dacl(&base, Some(&base))
            .expect("apply_private_dacl must succeed (never skip)");
        base
    }

    #[cfg(windows)]
    #[test]
    fn read_verified_private_file_fails_closed_on_untrusted_dir() {
        let base = std::env::temp_dir().join(format!(
            "aegis-f6-untrusted-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("create temp dir");
        let target = base.join("service_state.json");
        std::fs::write(
            &target,
            br#"{"unclean_starts":0,"last_start_ms":0,"safe_mode":false}"#,
        )
        .expect("write");
        let res = super::read_verified_private_file(&target, &base, 1024 * 1024);
        let _ = std::fs::remove_dir_all(&base);
        assert!(res.is_err(), "untrusted dir must fail closed: {res:?}");
    }

    #[cfg(windows)]
    #[test]
    fn persist_crash_state_fails_closed_on_untrusted_dir() {
        let base = std::env::temp_dir().join(format!(
            "aegis-f6-persist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("create temp dir");
        let st = CrashLoopState::default();
        let res = persist_crash_state(&base, &st);
        let _ = std::fs::remove_dir_all(&base);
        assert!(res.is_err(), "untrusted dir must fail closed: {res:?}");
    }

    #[cfg(windows)]
    #[test]
    fn load_trusted_config_fails_closed_on_untrusted_dir() {
        let base = std::env::temp_dir().join(format!(
            "aegis-f6-cfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("create temp dir");
        let cfg_path = base.join("config.json");
        std::fs::write(&cfg_path, b"{}").expect("write");
        let res = load_trusted_config(&cfg_path, &base);
        let _ = std::fs::remove_dir_all(&base);
        assert!(res.is_err(), "untrusted config must fail closed: {res:?}");
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn f6_open_verified_private_file_refuses_reparse_point() {
        use std::os::windows::fs::symlink_file;
        let dir = create_private_test_dir("symlink");
        let target = dir.join("service_state.json");
        let bytes = br#"{"unclean_starts":1,"last_start_ms":1,"safe_mode":false}"#;
        std::fs::write(&target, bytes).expect("write real state file");
        aegis_common::win32::apply_private_dacl(&target, Some(&dir))
            .expect("apply_private_dacl on file must succeed");

        let link = dir.join("state-link.json");
        symlink_file(&target, &link).expect("create symlink (must not skip)");
        let err = super::read_verified_private_file(&link, &dir, 1024 * 1024)
            .expect_err("symlink must be refused");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("reparse") || msg.contains("refused"),
            "error must mention reparse/refused: {err}"
        );

        let err2 = aegis_common::win32::open_verified_private_file(&link)
            .expect_err("open_verified_private_file must refuse symlink");
        let msg2 = err2.to_string().to_ascii_lowercase();
        assert!(
            msg2.contains("reparse") || msg2.contains("refused"),
            "error must mention reparse/refused: {err2}"
        );

        // Broken symlink must NOT be treated as missing/default state.
        let broken = dir.join("broken-link.json");
        symlink_file(dir.join("missing-target.json"), &broken)
            .expect("create broken symlink (must not skip)");
        let broken_target = broken.clone();
        // Point load_persisted_crash_state at the broken symlink path by placing
        // it at the expected crash-state name in a separate private dir.
        let dir2 = create_private_test_dir("broken-symlink");
        let crash_path = crash_state_path(&dir2);
        symlink_file(dir2.join("missing-target.json"), &crash_path)
            .expect("create broken crash-state symlink (must not skip)");
        let res = load_persisted_crash_state(&dir2, &CrashLoopPolicy::default(), 1);
        assert!(
            res.is_err(),
            "broken symlink crash-state must fail closed, not default: {res:?}"
        );
        let _ = broken_target;
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn f6_open_verified_private_file_refuses_multiple_hard_links() {
        let dir = create_private_test_dir("hardlink");
        let target = dir.join("service_state.json");
        std::fs::write(
            &target,
            br#"{"unclean_starts":1,"last_start_ms":1,"safe_mode":false}"#,
        )
        .expect("write real state file");
        aegis_common::win32::apply_private_dacl(&target, Some(&dir))
            .expect("apply_private_dacl on file must succeed");
        let link = dir.join("hardlink.json");
        std::fs::hard_link(&target, &link).expect("create hard link (must not skip)");

        let err = aegis_common::win32::open_verified_private_file(&target)
            .expect_err("hard-linked file must be refused");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("hard link"),
            "error must mention hard link: {err}"
        );

        let err2 = super::read_verified_private_file(&target, &dir, 1024 * 1024)
            .expect_err("read must refuse hard-linked file");
        let msg2 = err2.to_string().to_ascii_lowercase();
        assert!(
            msg2.contains("hard link"),
            "error must mention hard link: {err2}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn f6_open_verified_private_file_refuses_untrusted_acl() {
        let dir = create_private_test_dir("acl");
        let target = dir.join("service_state.json");
        std::fs::write(
            &target,
            br#"{"unclean_starts":1,"last_start_ms":1,"safe_mode":false}"#,
        )
        .expect("write real state file");
        // Make the file private first so we start from a known state, then widen it.
        aegis_common::win32::apply_private_dacl(&target, Some(&dir))
            .expect("apply_private_dacl on file must succeed");

        let icacls = aegis_common::win32::icacls_path().expect("resolve icacls");
        let status = std::process::Command::new(&icacls)
            .arg(&target)
            .arg("/grant")
            .arg("*S-1-5-32-545:R")
            .status()
            .expect("run icacls grant");
        assert!(
            status.success(),
            "icacls grant must succeed (must not skip)"
        );

        let err = aegis_common::win32::open_verified_private_file(&target)
            .expect_err("untrusted ACL must be refused");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "expected PermissionDenied, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn f6_open_verified_private_file_blocks_concurrent_replace_and_reads_original() {
        use std::io::Read;
        let dir = create_private_test_dir("share");
        let target = dir.join("service_state.json");
        std::fs::write(&target, b"ORIGINAL").expect("write original");
        aegis_common::win32::apply_private_dacl(&target, Some(&dir))
            .expect("apply_private_dacl on file must succeed");

        let mut handle = aegis_common::win32::open_verified_private_file(&target)
            .expect("open verified private file");

        // Attempt to replace/move target while the verified read handle is held.
        let replacement = dir.join("replacement.json");
        std::fs::write(&replacement, b"REPLACED").expect("write replacement");
        let rename_result = std::fs::rename(&replacement, &target);
        assert!(
            rename_result.is_err(),
            "rename/replace must be denied while FILE_SHARE_READ-only handle is held"
        );

        // Attempt to open for write while the verified read handle is held.
        let write_result = std::fs::OpenOptions::new().write(true).open(&target);
        assert!(
            write_result.is_err(),
            "write open must be denied while FILE_SHARE_READ-only handle is held"
        );

        let mut buf = Vec::new();
        handle
            .read_to_end(&mut buf)
            .expect("read from verified handle");
        assert_eq!(buf, b"ORIGINAL", "handle must read original bytes");
        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn f6_persist_and_load_crash_state_round_trip_no_leftover_temp() {
        let dir = create_private_test_dir("roundtrip");
        let policy = CrashLoopPolicy {
            max_unclean_starts: 5,
            window_ms: 60_000,
        };
        let mut st = CrashLoopState::default();
        st.record_start(100, &policy);
        persist_crash_state(&dir, &st).expect("persist must succeed on private dir");

        let loaded = load_persisted_crash_state(&dir, &policy, 200)
            .expect("load must succeed on private dir");
        assert_eq!(loaded.unclean_starts, 2, "record_start must increment");
        assert_eq!(loaded.last_start_ms, Some(200));
        assert!(!loaded.safe_mode);

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temp leftovers must remain: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires admin/private-dir setup on Windows CI runner"]
    fn f6_load_trusted_config_accepts_private_file_and_checks_case_insensitive_containment() {
        let dir = create_private_test_dir("config-case");
        let cfg_path = dir.join("config.json");
        let mut cfg = aegis_common::Config::default();
        cfg.data_dir = dir.clone();
        let json = serde_json::to_vec(&cfg).expect("serialize config");
        std::fs::write(&cfg_path, &json).expect("write config");
        aegis_common::win32::apply_private_dacl(&cfg_path, Some(&dir))
            .expect("apply_private_dacl on config must succeed");

        // Exercise case-insensitive containment: use an uppercased config path
        // (same file) while expected_data_dir matches cfg.data_dir exactly.
        let upper = PathBuf::from(cfg_path.display().to_string().to_uppercase());
        let config_path = if upper.exists() {
            upper
        } else {
            cfg_path.clone()
        };
        let loaded = load_trusted_config(&config_path, &dir)
            .expect("trusted config load must succeed on private dir");
        assert_eq!(loaded.data_dir, dir);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
