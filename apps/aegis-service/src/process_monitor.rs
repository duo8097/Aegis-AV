//! User-mode process monitor (M3).
//!
//! Polling-based, by design (D-8). It **will miss** short-lived processes;
//! ETW-based visibility is M4.

use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessInfo {
    pub pid: u32,
    pub image_path: PathBuf,
}

pub trait ProcessSource {
    fn snapshot(&self) -> std::io::Result<Vec<ProcessInfo>>;
}

/// Tracks seen process images and emits newly-seen image paths.
#[derive(Debug, Default)]
pub struct ProcessMonitor<S: ProcessSource> {
    source: S,
    seen: BTreeSet<PathBuf>,
}

impl<S: ProcessSource> ProcessMonitor<S> {
    pub fn new(source: S) -> Self {
        Self {
            source,
            seen: BTreeSet::new(),
        }
    }

    /// Poll once and return newly-seen image paths (canonicalized by caller).
    pub fn poll_new_images(&mut self) -> std::io::Result<Vec<PathBuf>> {
        let snap = self.source.snapshot()?;
        let mut new = Vec::new();
        for p in snap {
            if self.seen.insert(p.image_path.clone()) {
                new.push(p.image_path);
            }
        }
        Ok(new)
    }

    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Seq(RefCell<Vec<Vec<ProcessInfo>>>);
    impl ProcessSource for Seq {
        fn snapshot(&self) -> std::io::Result<Vec<ProcessInfo>> {
            let mut b = self.0.borrow_mut();
            if b.is_empty() {
                Ok(vec![])
            } else {
                Ok(b.remove(0))
            }
        }
    }

    #[test]
    fn reports_new_images_once() {
        let src = Seq(RefCell::new(vec![
            vec![ProcessInfo {
                pid: 1,
                image_path: PathBuf::from(r"C:\a.exe"),
            }],
            vec![
                ProcessInfo {
                    pid: 1,
                    image_path: PathBuf::from(r"C:\a.exe"),
                },
                ProcessInfo {
                    pid: 2,
                    image_path: PathBuf::from(r"C:\b.exe"),
                },
            ],
            vec![ProcessInfo {
                pid: 3,
                image_path: PathBuf::from(r"C:\b.exe"),
            }],
        ]));
        let mut m = ProcessMonitor::new(src);
        assert_eq!(
            m.poll_new_images().unwrap(),
            vec![PathBuf::from(r"C:\a.exe")]
        );
        assert_eq!(
            m.poll_new_images().unwrap(),
            vec![PathBuf::from(r"C:\b.exe")]
        );
        assert!(m.poll_new_images().unwrap().is_empty());
        assert_eq!(m.seen_len(), 2);
    }

    #[test]
    fn documents_polling_limitation() {
        // This test documents the known limitation (D-8): a process that appears
        // and exits between polls is never observed.
        let src = Seq(RefCell::new(vec![
            vec![], // short-lived process existed here but poll missed it
            vec![],
        ]));
        let mut m = ProcessMonitor::new(src);
        assert!(m.poll_new_images().unwrap().is_empty());
        assert!(m.poll_new_images().unwrap().is_empty());
    }
}
