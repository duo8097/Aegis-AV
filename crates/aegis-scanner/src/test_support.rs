//! Test-only helpers shared by the scanner and walker test modules.

#[cfg(windows)]
mod windows {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    /// A deny-read ACE applied to a directory for the current user.
    ///
    /// `icacls` is used because no extra dependency is needed and the current
    /// user owns the temporary directory, so no administrator rights are
    /// required. The ACE is removed again on drop, even when the test panics,
    /// so the temporary directory can still be cleaned up.
    pub(crate) struct DeniedRead {
        path: PathBuf,
        user: String,
    }

    impl DeniedRead {
        /// Deny read/list access on `path`.
        ///
        /// Returns `None` when `icacls` is unavailable or the ACL could not be
        /// changed; callers skip the test in that case.
        pub(crate) fn new(path: &Path) -> Option<Self> {
            let user = std::env::var("USERNAME").ok()?;
            let status = Command::new("icacls")
                .arg(path)
                .arg("/deny")
                .arg(format!("{user}:(OI)(CI)(RX)"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .ok()?;
            if !status.success() {
                return None;
            }
            Some(Self {
                path: path.to_path_buf(),
                user,
            })
        }
    }

    impl Drop for DeniedRead {
        fn drop(&mut self) {
            let _ = Command::new("icacls")
                .arg(&self.path)
                .arg("/remove:d")
                .arg(&self.user)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[cfg(windows)]
pub(crate) use windows::DeniedRead;
