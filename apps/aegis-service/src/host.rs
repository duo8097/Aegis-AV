use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use aegis_common::Config;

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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
}
