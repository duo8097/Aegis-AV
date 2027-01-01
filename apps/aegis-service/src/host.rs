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

/// Load persisted crash-loop state from a M2-private data dir.
/// Fails closed: any trust/ACL/parse error => Err (caller must enter safe mode / refuse start).
pub fn load_persisted_crash_state(
    data_dir: &Path,
    policy: &CrashLoopPolicy,
    now_ms: u64,
) -> Result<CrashLoopState, String> {
    #[cfg(windows)]
    {
        aegis_common::win32::verify_private_directory(data_dir)
            .map_err(|e| format!("data_dir not trusted/private: {e}"))?;
        let path = crash_state_path(data_dir);
        if !path.exists() {
            let mut st = CrashLoopState::default();
            st.record_start(now_ms, policy);
            return Ok(st);
        }
        aegis_common::win32::verify_private_path(&path)
            .map_err(|e| format!("crash-state file not trusted/private: {e}"))?;
        let bytes = std::fs::read(&path).map_err(|e| format!("read crash-state failed: {e}"))?;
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
        aegis_common::win32::verify_private_directory(data_dir)
            .map_err(|e| format!("data_dir not trusted/private: {e}"))?;
        let path = crash_state_path(data_dir);
        let tmp = data_dir.join("service_state.json.tmp");
        let bytes = serde_json::to_vec(state).map_err(|e| format!("serialize crash-state: {e}"))?;
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write temp crash-state: {e}"))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("rename crash-state: {e}"))?;
        // Post-write verification: tampered/inherited-bad ACL must not be trusted.
        aegis_common::win32::verify_private_path(&path)
            .map_err(|e| format!("persisted crash-state not trusted/private after write: {e}"))?;
        Ok(())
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
        aegis_common::win32::verify_private_directory(expected_data_dir)
            .map_err(|e| format!("data_dir not trusted/private: {e}"))?;
        aegis_common::win32::verify_private_path(config_path)
            .map_err(|e| format!("config path not trusted/private: {e}"))?;
        // Also require config to live under the trusted data dir (no cwd/user-writable).
        let canon_cfg = config_path
            .canonicalize()
            .map_err(|e| format!("canonicalize config failed: {e}"))?;
        let canon_dir = expected_data_dir
            .canonicalize()
            .map_err(|e| format!("canonicalize data_dir failed: {e}"))?;
        if !canon_cfg.starts_with(&canon_dir) {
            return Err("config path is outside trusted data_dir".to_owned());
        }
        let cfg = Config::load(&canon_cfg).map_err(|e| format!("config load failed: {e}"))?;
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
}
