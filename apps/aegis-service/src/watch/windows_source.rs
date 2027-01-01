//! Windows ReadDirectoryChangesW-backed event source.

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use aegis_common::win32_watch::{DirWatcher, WatchSignal};

    use super::super::{FileEventSource, WatchEvent};

    pub struct ReadDirectoryChangesSource {
        watcher: DirWatcher,
        overflow: bool,
    }

    impl ReadDirectoryChangesSource {
        pub fn open(dir: &Path) -> io::Result<Self> {
            Ok(Self {
                watcher: DirWatcher::open(dir)?,
                overflow: false,
            })
        }

        pub fn take_overflow(&mut self) -> bool {
            std::mem::take(&mut self.overflow)
        }

        pub fn dir(&self) -> &Path {
            self.watcher.dir()
        }

        pub fn poll_with_timeout(&mut self, timeout_ms: u32) -> io::Result<Vec<WatchEvent>> {
            let signals = self.watcher.poll(timeout_ms)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let mut out = Vec::new();
            for s in signals {
                match s {
                    WatchSignal::Changed(path) => out.push(WatchEvent { path, tick_ms: now }),
                    WatchSignal::Overflow => {
                        self.overflow = true;
                    }
                }
            }
            Ok(out)
        }
    }

    impl FileEventSource for ReadDirectoryChangesSource {
        fn poll_events(&mut self) -> Vec<WatchEvent> {
            self.poll_with_timeout(0).unwrap_or_else(|_| {
                self.overflow = true;
                Vec::new()
            })
        }
    }
}

#[cfg(windows)]
pub use imp::ReadDirectoryChangesSource;
