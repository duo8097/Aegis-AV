use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A raw watcher event (from OS or fake).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    pub path: PathBuf,
    /// Monotonic tick (milliseconds) when observed.
    pub tick_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherConfig {
    pub debounce: Duration,
    pub max_items: usize,
    pub max_bytes: usize,
    /// Canonicalized/normalized paths that must never be scanned (data_dir, quarantine, etc).
    pub denied_prefixes: Vec<PathBuf>,
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(1500),
            max_items: 10_000,
            max_bytes: 16 * 1024 * 1024,
            denied_prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyRoot {
    pub root: PathBuf,
    pub dropped_events: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherOutcome {
    /// Paths ready to scan now.
    pub ready: Vec<PathBuf>,
    /// Overflow happened; roots marked dirty (needs rescan). Never silent.
    pub overflow: Option<DirtyRoot>,
    /// Events dropped because path is denied (self-path guard).
    pub denied_drops: u64,
}

/// Pure debounce/coalesce queue.
#[derive(Debug)]
pub struct DebouncedWatcher {
    cfg: WatcherConfig,
    pending: BTreeMap<PathBuf, u64>, // path -> last_seen_tick
    ready: VecDeque<PathBuf>,
    queued_bytes: usize,
    dirty: BTreeMap<PathBuf, u64>,
    denied_drops: u64,
}

impl DebouncedWatcher {
    pub fn new(cfg: WatcherConfig) -> Self {
        Self {
            cfg,
            pending: BTreeMap::new(),
            ready: VecDeque::new(),
            queued_bytes: 0,
            dirty: BTreeMap::new(),
            denied_drops: 0,
        }
    }

    fn is_denied(&self, path: &Path) -> bool {
        self.cfg
            .denied_prefixes
            .iter()
            .any(|p| aegis_quarantine::path_is_within(path, p))
    }

    fn path_bytes(path: &Path) -> usize {
        path.as_os_str().len()
    }

    fn root_for(path: &Path) -> PathBuf {
        // Best-effort: use the volume/root prefix as a dirty scope.
        let mut comps = path.components();
        let Some(first) = comps.next() else {
            return path.to_path_buf();
        };
        // On Windows a path like C:\foo has Prefix then RootDir.
        if matches!(first, std::path::Component::Prefix(_)) {
            if let Some(second) = comps.next() {
                if matches!(second, std::path::Component::RootDir) {
                    let mut p = PathBuf::from(first.as_os_str());
                    p.push(second.as_os_str());
                    return p;
                }
                let mut p = PathBuf::from(first.as_os_str());
                p.push(second.as_os_str());
                return p;
            }
        }
        if matches!(first, std::path::Component::RootDir) {
            return PathBuf::from(first.as_os_str());
        }
        PathBuf::from(first.as_os_str())
    }

    /// Push a raw event. On overflow, drops the event but marks the root dirty.
    pub fn push(&mut self, ev: WatchEvent) -> Option<DirtyRoot> {
        if self.is_denied(&ev.path) {
            self.denied_drops += 1;
            return None;
        }
        let bytes = Self::path_bytes(&ev.path);
        let is_new = !self.pending.contains_key(&ev.path);
        let projected_items = self.pending.len() + self.ready.len() + usize::from(is_new);
        let projected_bytes = self.queued_bytes + if is_new { bytes } else { 0 };
        if projected_items > self.cfg.max_items || projected_bytes > self.cfg.max_bytes {
            let root = Self::root_for(&ev.path);
            let entry = self.dirty.entry(root.clone()).or_insert(0);
            *entry += 1;
            return Some(DirtyRoot {
                root,
                dropped_events: *entry,
            });
        }
        if is_new {
            self.queued_bytes += bytes;
        }
        self.pending.insert(ev.path, ev.tick_ms);
        None
    }

    /// Advance time; moves quiet paths to ready.
    pub fn poll(&mut self, now_ms: u64) -> WatcherOutcome {
        let debounce_ms = self.cfg.debounce.as_millis() as u64;
        let mut matured = Vec::new();
        for (path, seen) in &self.pending {
            if now_ms.saturating_sub(*seen) >= debounce_ms {
                matured.push(path.clone());
            }
        }
        for path in &matured {
            if self.pending.remove(path).is_some() {
                self.queued_bytes = self.queued_bytes.saturating_sub(Self::path_bytes(path));
                self.ready.push_back(path.clone());
            }
        }
        let overflow = self.dirty.iter().next().map(|(root, dropped)| DirtyRoot {
            root: root.clone(),
            dropped_events: *dropped,
        });
        WatcherOutcome {
            ready: std::mem::take(&mut self.ready).into_iter().collect(),
            overflow,
            denied_drops: std::mem::take(&mut self.denied_drops),
        }
    }

    pub fn take_dirty_roots(&mut self) -> Vec<DirtyRoot> {
        std::mem::take(&mut self.dirty)
            .into_iter()
            .map(|(root, dropped_events)| DirtyRoot {
                root,
                dropped_events,
            })
            .collect()
    }

    /// Record an OS-level overflow (e.g. ReadDirectoryChangesW buffer overflow).
    /// Marks the root dirty; never silent.
    pub fn push_overflow(&mut self, path: &Path) -> DirtyRoot {
        let root = Self::root_for(path);
        let entry = self.dirty.entry(root.clone()).or_insert(0);
        *entry += 1;
        DirtyRoot {
            root,
            dropped_events: *entry,
        }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> WatcherConfig {
        WatcherConfig {
            debounce: Duration::from_millis(100),
            max_items: 3,
            max_bytes: 1024,
            denied_prefixes: vec![PathBuf::from(r"C:\AegisData")],
        }
    }

    #[test]
    fn coalesces_burst_into_one_ready_path() {
        let mut w = DebouncedWatcher::new(cfg());
        for t in [0, 10, 20, 30] {
            assert!(w
                .push(WatchEvent {
                    path: PathBuf::from(r"C:\Users\a\x.txt"),
                    tick_ms: t
                })
                .is_none());
        }
        assert_eq!(w.pending_len(), 1);
        let out = w.poll(129);
        assert!(out.ready.is_empty());
        let out = w.poll(130);
        assert_eq!(out.ready, vec![PathBuf::from(r"C:\Users\a\x.txt")]);
    }

    #[test]
    fn overflow_marks_dirty_and_never_silent() {
        let mut w = DebouncedWatcher::new(cfg());
        assert!(w
            .push(WatchEvent {
                path: PathBuf::from("C:\\a"),
                tick_ms: 0
            })
            .is_none());
        assert!(w
            .push(WatchEvent {
                path: PathBuf::from("C:\\b"),
                tick_ms: 0
            })
            .is_none());
        assert!(w
            .push(WatchEvent {
                path: PathBuf::from("C:\\c"),
                tick_ms: 0
            })
            .is_none());
        let overflow = w
            .push(WatchEvent {
                path: PathBuf::from("C:\\d\\e.txt"),
                tick_ms: 0,
            })
            .unwrap();
        assert_eq!(overflow.root, PathBuf::from("C:\\"));
        assert_eq!(overflow.dropped_events, 1);
        let out = w.poll(200);
        // original 3 still become ready; overflow recorded
        assert_eq!(out.ready.len(), 3);
        assert!(out.overflow.is_some());
    }

    #[test]
    fn denied_self_path_is_ignored() {
        let mut w = DebouncedWatcher::new(cfg());
        assert!(w
            .push(WatchEvent {
                path: PathBuf::from(r"C:\AegisData\quarantine\obj.bin"),
                tick_ms: 0
            })
            .is_none());
        let out = w.poll(1000);
        assert!(out.ready.is_empty());
        assert_eq!(out.denied_drops, 1);
    }

    #[test]
    fn different_paths_not_coalesced() {
        let mut w = DebouncedWatcher::new(cfg());
        w.push(WatchEvent {
            path: PathBuf::from("C:\\a.txt"),
            tick_ms: 0,
        });
        w.push(WatchEvent {
            path: PathBuf::from("C:\\b.txt"),
            tick_ms: 0,
        });
        let out = w.poll(200);
        assert_eq!(out.ready.len(), 2);
    }

    #[test]
    fn os_overflow_marks_dirty_root() {
        let mut w = DebouncedWatcher::new(cfg());
        let d = w.push_overflow(Path::new("C:\\Users\\x\\file.txt"));
        assert_eq!(d.root, PathBuf::from("C:\\"));
        let out = w.poll(0);
        assert!(out.overflow.is_some());
    }

    #[test]
    fn denied_prefix_blocks_aliases_and_not_siblings() {
        let mut c = cfg();
        c.debounce = Duration::from_millis(100);
        c.denied_prefixes = vec![PathBuf::from(r"C:\ProgramData\Aegis")];
        let mut w = DebouncedWatcher::new(c);

        // case-insensitive alias
        assert!(w
            .push_path(PathBuf::from(r"C:\PROGRAMDATA\AEGIS\config.json"))
            .is_none());
        assert_eq!(w.pending_len(), 0);

        // \\?\ prefix alias
        assert!(w
            .push_path(PathBuf::from(r"\\?\C:\ProgramData\Aegis\config.json"))
            .is_none());
        assert_eq!(w.pending_len(), 0);

        // dotdot traversal that resolves under the denied root
        assert!(w
            .push_path(PathBuf::from(r"C:\ProgramData\Aegis\sub\..\config.json"))
            .is_none());
        assert_eq!(w.pending_len(), 0);

        // trailing dot segment in root/path form
        assert!(w
            .push_path(PathBuf::from(r"C:\ProgramData\Aegis.\config.json"))
            .is_none());
        assert_eq!(w.pending_len(), 0);

        // sibling directories must NOT be excluded
        let _ = w.push_path(PathBuf::from(r"C:\ProgramData\Aegis2\config.json"));
        assert_eq!(w.pending_len(), 1);
        let _ = w.push_path(PathBuf::from(r"C:\ProgramData\Aegis-backup\config.json"));
        assert_eq!(w.pending_len(), 2);
    }
}
