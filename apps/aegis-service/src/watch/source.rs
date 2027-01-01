//! File event source abstraction (M3).
//!
//! The real backend (ReadDirectoryChangesW) is OS-specific; this trait allows
//! the service loop to be tested with a deterministic fake.

use super::WatchEvent;

/// Source of raw file-system events.
pub trait FileEventSource {
    /// Drain available events. Returns an empty vec when no events are ready.
    fn poll_events(&mut self) -> Vec<WatchEvent>;
}

/// Deterministic fake event source for tests.
#[derive(Debug, Default, Clone)]
pub struct FakeFileEventSource {
    batches: Vec<Vec<WatchEvent>>,
}

impl FakeFileEventSource {
    #[must_use]
    pub fn new() -> Self {
        Self {
            batches: Vec::new(),
        }
    }

    /// Enqueue a batch of events to be returned by the next `poll_events` call.
    pub fn push_batch(&mut self, events: Vec<WatchEvent>) {
        self.batches.push(events);
    }
}

impl FileEventSource for FakeFileEventSource {
    fn poll_events(&mut self) -> Vec<WatchEvent> {
        if self.batches.is_empty() {
            Vec::new()
        } else {
            self.batches.remove(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn fake_returns_batches_in_order() {
        let mut src = FakeFileEventSource::new();
        src.push_batch(vec![WatchEvent {
            path: PathBuf::from(r"C:\a.txt"),
            tick_ms: 1,
        }]);
        src.push_batch(vec![
            WatchEvent {
                path: PathBuf::from(r"C:\b.txt"),
                tick_ms: 2,
            },
            WatchEvent {
                path: PathBuf::from(r"C:\c.txt"),
                tick_ms: 3,
            },
        ]);

        let first = src.poll_events();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].path, PathBuf::from(r"C:\a.txt"));

        let second = src.poll_events();
        assert_eq!(second.len(), 2);

        let empty = src.poll_events();
        assert!(empty.is_empty());
    }
}
