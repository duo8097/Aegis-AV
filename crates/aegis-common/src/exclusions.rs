//! Scan exclusions.
//!
//! Patterns are globs matched against normalized absolute paths, never bare
//! file names. Matching is case-insensitive on Windows, `*` and `?` do not
//! cross path separators (use `**` for that), and backslashes in patterns are
//! treated as path separators on every platform so a configuration behaves the
//! same everywhere. Both the requested and the canonicalized form of a path
//! are matched, so `..` and junction tricks cannot bypass an exclusion.

use std::path::{Path, PathBuf};

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use thiserror::Error;

/// Error returned for an invalid exclusion pattern.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExclusionError {
    /// The pattern is empty.
    #[error("exclusion pattern must not be empty")]
    Empty,
    /// The pattern is not a valid glob.
    #[error("invalid exclusion pattern `{pattern}`: {message}")]
    Invalid {
        /// The rejected pattern.
        pattern: String,
        /// Parser message.
        message: String,
    },
    /// The pattern is so broad that it would disable scanning.
    #[error("exclusion pattern `{0}` is too broad")]
    TooBroad(String),
    /// The matcher for the whole pattern set could not be compiled.
    #[error("could not compile exclusion patterns: {0}")]
    Compile(String),
}

/// Validate one exclusion pattern.
///
/// # Errors
/// Returns [`ExclusionError`] when the pattern is empty, is not a valid glob,
/// matches everything, or only names a drive root such as `C:\`.
pub fn validate_pattern(pattern: &str) -> Result<(), ExclusionError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(ExclusionError::Empty);
    }
    let glob = build_glob(trimmed)?;
    let normalized = normalize_pattern(trimmed);
    if is_bare_all(&normalized) || matches_every_path(&glob) || is_drive_prefix_only(&normalized) {
        return Err(ExclusionError::TooBroad(pattern.to_owned()));
    }
    Ok(())
}

/// A compiled set of exclusion patterns.
#[derive(Debug, Default)]
pub struct ExclusionSet {
    patterns: Vec<String>,
    matcher: GlobSet,
    warnings: Vec<String>,
}

impl ExclusionSet {
    /// Compile patterns, rejecting invalid or dangerously broad ones.
    ///
    /// Patterns that are valid but broad (for example `C:\**`) are accepted
    /// because the configuration is administrator-owned; a warning describing
    /// them is available from [`ExclusionSet::warnings`].
    ///
    /// # Errors
    /// Returns [`ExclusionError`] if any pattern is invalid.
    pub fn compile(patterns: &[String]) -> Result<Self, ExclusionError> {
        let mut globs = Vec::with_capacity(patterns.len());
        for pattern in patterns {
            validate_pattern(pattern)?;
            globs.push(build_glob(pattern.trim())?);
        }

        let mut builder = GlobSetBuilder::new();
        for glob in &globs {
            builder.add(glob.clone());
        }
        let matcher = builder
            .build()
            .map_err(|error| ExclusionError::Compile(error.to_string()))?;
        let warnings = collect_warnings(&matcher, patterns);

        Ok(Self {
            patterns: patterns.to_vec(),
            matcher,
            warnings,
        })
    }

    /// Return the first pattern matching `path`, if any.
    ///
    /// The path is made absolute and matched in both its requested and
    /// canonicalized form (when it exists). Bare file names are never matched:
    /// a relative path is first resolved against the current directory.
    #[must_use]
    pub fn matched_pattern(&self, path: &Path) -> Option<&str> {
        let mut first: Option<usize> = None;
        for form in path_forms(path) {
            for index in self.matcher.matches(&form) {
                first = Some(first.map_or(index, |current| current.min(index)));
                if first == Some(0) {
                    return self.patterns.first().map(String::as_str);
                }
            }
        }
        first
            .and_then(|index| self.patterns.get(index))
            .map(String::as_str)
    }

    /// Whether `path` is excluded.
    #[must_use]
    pub fn is_excluded(&self, path: &Path) -> bool {
        self.matched_pattern(path).is_some()
    }

    /// The patterns in this set.
    #[must_use]
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    /// Warnings collected while compiling, one per broad pattern.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Build one matcher with the exclusion-specific options.
fn build_glob(pattern: &str) -> Result<Glob, ExclusionError> {
    let normalized = normalize_pattern(pattern);
    GlobBuilder::new(&normalized)
        .case_insensitive(cfg!(windows))
        .literal_separator(true)
        .backslash_escape(false)
        .build()
        .map_err(|error| ExclusionError::Invalid {
            pattern: pattern.to_owned(),
            message: error.to_string(),
        })
}

/// Normalize pattern separators to `/` (globset's internal separator).
fn normalize_pattern(pattern: &str) -> String {
    pattern.trim().replace('\\', "/")
}

/// Patterns that match every absolute path.
fn is_bare_all(pattern: &str) -> bool {
    matches!(pattern, "*" | "**" | "**/*" | "*/*")
}

/// Whether `glob` matches every path the exclusion matcher can see.
///
/// Matching considers both the plain path and its trailing-separator form, so
/// `**/` matches everything even though it never matches a path without a
/// trailing separator. The check therefore requires a representative probe to
/// match in at least one form.
fn matches_every_path(glob: &Glob) -> bool {
    let matcher = glob.compile_matcher();
    ROOT_PROBES
        .iter()
        .chain(TOP_LEVEL_PROBES.iter())
        .chain(FILE_PROBES.iter())
        .chain(EXECUTABLE_PROBES.iter())
        .all(|probe| matcher.is_match(probe) || matcher.is_match(format!("{probe}/")))
}

/// Patterns that only name a drive (`C:`, `C:\`, `C:/`).
fn is_drive_prefix_only(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    let Some(drive) = chars.next() else {
        return false;
    };
    if !drive.is_ascii_alphabetic() || chars.next() != Some(':') {
        return false;
    }
    chars.all(|character| character == '/' || character == '\\')
}

/// All absolute forms of `path` that matching considers.
fn path_forms(path: &Path) -> Vec<String> {
    let mut forms = Vec::new();
    if let Ok(absolute) = std::path::absolute(path) {
        push_forms(&strip_verbatim(&absolute), &mut forms);
    }
    if let Ok(canonical) = path.canonicalize() {
        push_forms(&strip_verbatim(&canonical), &mut forms);
    }
    forms
}

/// Push the path with and without a trailing separator, deduplicated.
fn push_forms(path: &Path, forms: &mut Vec<String>) {
    let text = path.to_string_lossy().replace('\\', "/");
    let mut base = text.trim_end_matches('/').to_owned();
    if base.is_empty() {
        base.push('/');
    } else if base.len() == 2
        && base.ends_with(':')
        && base.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    {
        // `C:` alone is drive-relative; keep the drive root `C:/`.
        base.push('/');
    }
    if !forms.contains(&base) {
        forms.push(base.clone());
    }
    let with_separator = if base.ends_with('/') {
        base
    } else {
        format!("{base}/")
    };
    if !forms.contains(&with_separator) {
        forms.push(with_separator);
    }
}

/// Remove a `\\?\` verbatim prefix so verbatim and normal paths compare equal.
#[cfg(windows)]
fn strip_verbatim(path: &Path) -> PathBuf {
    use std::path::{Component, Prefix};

    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::VerbatimDisk(drive) => result.push(format!("{}:", char::from(drive))),
                Prefix::VerbatimUNC(server, share) => result.push(format!(
                    r"\\{}\{}",
                    server.to_string_lossy(),
                    share.to_string_lossy()
                )),
                Prefix::Disk(drive) => result.push(format!("{}:", char::from(drive))),
                Prefix::UNC(server, share) => result.push(format!(
                    r"\\{}\{}",
                    server.to_string_lossy(),
                    share.to_string_lossy()
                )),
                // No meaningful non-verbatim equivalent exists for device
                // namespaces or volume GUIDs; leave the path untouched.
                Prefix::Verbatim(_) | Prefix::DeviceNS(_) => return path.to_path_buf(),
            },
            Component::RootDir => result.push(Path::new("\\")),
            Component::CurDir => {}
            Component::ParentDir => result.push(".."),
            Component::Normal(name) => result.push(name),
        }
    }
    result
}

/// On non-Windows platforms there are no verbatim prefixes to strip.
#[cfg(not(windows))]
fn strip_verbatim(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Representative absolute paths used to spot overly broad patterns.
const ROOT_PROBES: [&str; 3] = ["C:/", "D:/", "//server/share/"];
const TOP_LEVEL_PROBES: [&str; 4] = ["C:/Windows", "C:/Users", "D:/data", "//server/share/docs"];
const FILE_PROBES: [&str; 4] = [
    "C:/Windows/System32/kernel32.dll",
    "C:/Users/Public/Downloads/setup.exe",
    "D:/projects/app/src/main.rs",
    "//server/share/docs/report.pdf",
];
/// Executable files across drives and depths: a pattern matching all of them
/// (for example `**\*.exe`) silently disables scanning of executables.
const EXECUTABLE_PROBES: [&str; 4] = [
    "C:/Windows/System32/notepad.exe",
    "C:/Users/Public/Downloads/setup.exe",
    "D:/tools/aegis-test.exe",
    "//server/share/deploy/installer.exe",
];

/// Collect one warning per pattern that would exclude far more than intended.
fn collect_warnings(matcher: &GlobSet, patterns: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    for (index, pattern) in patterns.iter().enumerate() {
        let matches = |probe: &str| matcher.matches(probe).binary_search(&index).is_ok();
        let reason = if ROOT_PROBES.iter().any(|probe| matches(probe)) {
            Some("it matches a drive root")
        } else if FILE_PROBES.iter().all(|probe| matches(probe)) {
            Some("it matches every file")
        } else if EXECUTABLE_PROBES.iter().all(|probe| matches(probe)) {
            Some("it matches every executable")
        } else if TOP_LEVEL_PROBES.iter().any(|probe| matches(probe)) {
            Some("it matches an entire top-level directory")
        } else {
            None
        };
        if let Some(reason) = reason {
            warnings.push(format!(
                "exclusion pattern `{pattern}` is broad: {reason}; it may exclude far more than intended"
            ));
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(patterns: &[&str]) -> ExclusionSet {
        let patterns: Vec<String> = patterns
            .iter()
            .map(|pattern| (*pattern).to_owned())
            .collect();
        ExclusionSet::compile(&patterns).expect("patterns compile")
    }

    /// Join a temp path with a Windows-style relative suffix; the pattern
    /// normalizer turns the backslashes into separators on every platform.
    fn pattern_under(root: &Path, suffix: &str) -> String {
        format!("{}\\{}", root.display(), suffix.replace('/', "\\"))
    }

    #[test]
    fn obvious_patterns_are_rejected() {
        assert_eq!(validate_pattern(""), Err(ExclusionError::Empty));
        assert_eq!(validate_pattern("   "), Err(ExclusionError::Empty));
        assert!(matches!(
            validate_pattern("**"),
            Err(ExclusionError::TooBroad(_))
        ));
        assert!(matches!(
            validate_pattern("*"),
            Err(ExclusionError::TooBroad(_))
        ));
        assert!(matches!(
            validate_pattern("**/*"),
            Err(ExclusionError::TooBroad(_))
        ));
        assert!(matches!(
            validate_pattern(r"**\*"),
            Err(ExclusionError::TooBroad(_))
        ));
        // Trailing-separator and equivalent recursive forms match everything
        // because matching also tries the path with a trailing separator.
        for pattern in ["**/", r"**\", "**/**", "*/**"] {
            assert!(
                matches!(validate_pattern(pattern), Err(ExclusionError::TooBroad(_))),
                "`{pattern}` must be rejected"
            );
        }
        assert!(matches!(
            validate_pattern("["),
            Err(ExclusionError::Invalid { .. })
        ));
    }

    #[test]
    fn drive_roots_are_rejected() {
        for pattern in [r"C:\", "C:/", "C:", r"D:\", r"C:\\"] {
            assert!(
                matches!(validate_pattern(pattern), Err(ExclusionError::TooBroad(_))),
                "`{pattern}` must be rejected"
            );
        }
    }

    #[test]
    fn normal_patterns_pass() {
        validate_pattern(r"C:\ProgramData\Vendor\*").expect("a normal pattern is valid");
        validate_pattern(r"**\node_modules\**").expect("a normal pattern is valid");
        validate_pattern("C:/Windows/Temp/**").expect("a normal pattern is valid");
    }

    #[test]
    fn exact_path_matches() {
        let temp = tempfile::tempdir().expect("temp dir");
        let pattern = pattern_under(temp.path(), "excluded.txt");
        let exclusions = set(&[&pattern]);

        assert_eq!(
            exclusions.matched_pattern(&temp.path().join("excluded.txt")),
            Some(pattern.as_str())
        );
        assert!(!exclusions.is_excluded(&temp.path().join("excluded.txt.bak")));
        assert!(!exclusions.is_excluded(&temp.path().join("other.txt")));
        assert_eq!(exclusions.patterns(), std::slice::from_ref(&pattern));
    }

    #[test]
    fn wildcard_matches_one_component_only() {
        let temp = tempfile::tempdir().expect("temp dir");
        let pattern = pattern_under(temp.path(), "logs/*.log");
        let exclusions = set(&[&pattern]);

        assert!(exclusions.is_excluded(&temp.path().join("logs").join("app.log")));
        assert!(!exclusions.is_excluded(&temp.path().join("logs").join("sub").join("app.log")));
        assert!(!exclusions.is_excluded(&temp.path().join("logs").join("app.txt")));
    }

    #[test]
    fn recursive_wildcard_matches_any_depth() {
        let temp = tempfile::tempdir().expect("temp dir");
        let pattern = pattern_under(temp.path(), "**/node_modules/**");
        let exclusions = set(&[&pattern]);

        assert!(exclusions.is_excluded(
            &temp
                .path()
                .join("projects")
                .join("app")
                .join("node_modules")
                .join("left-pad")
                .join("index.js")
        ));
        assert!(exclusions.is_excluded(&temp.path().join("node_modules").join("x.js")));
        assert!(!exclusions.is_excluded(
            &temp
                .path()
                .join("projects")
                .join("app")
                .join("src")
                .join("main.rs")
        ));
    }

    #[test]
    fn matching_is_case_insensitive_on_windows() {
        let temp = tempfile::tempdir().expect("temp dir");
        let pattern = pattern_under(temp.path(), "Excluded.TXT");
        let exclusions = set(&[&pattern]);
        let lower = temp.path().join("excluded.txt");

        assert_eq!(exclusions.is_excluded(&lower), cfg!(windows));
    }

    #[test]
    fn trailing_separator_and_directory_paths_match() {
        let temp = tempfile::tempdir().expect("temp dir");
        let scan = temp.path().join("scan");
        let exclusions = set(&[
            &pattern_under(temp.path(), "scan/**"),
            &pattern_under(temp.path(), "cache/"),
        ]);

        // A `**` suffix matches the directory itself and everything below it.
        assert!(exclusions.is_excluded(&scan));
        assert!(exclusions.is_excluded(&scan.join("nested").join("file.bin")));
        // A pattern written with a trailing separator still matches the
        // directory, fed either with or without a trailing separator.
        assert!(exclusions.is_excluded(&temp.path().join("cache")));
        assert!(exclusions.is_excluded(&temp.path().join("cache").join("")));
        assert!(!exclusions.is_excluded(&temp.path().join("cache").join("file.bin")));
    }

    #[test]
    fn path_outside_all_patterns_is_not_excluded() {
        let temp = tempfile::tempdir().expect("temp dir");
        let other = tempfile::tempdir().expect("temp dir");
        let exclusions = set(&[&pattern_under(temp.path(), "**")]);

        assert!(!exclusions.is_excluded(&other.path().join("file.txt")));
    }

    #[test]
    fn bare_file_name_never_matches() {
        let exclusions = set(&[r"C:\Windows\System32\svchost.exe"]);

        assert!(!exclusions.is_excluded(Path::new("svchost.exe")));

        // A bare-name pattern also cannot match a full path elsewhere.
        let bare = set(&["svchost.exe"]);
        assert!(!bare.is_excluded(Path::new(r"C:\Windows\System32\svchost.exe")));
    }

    #[test]
    fn canonicalized_paths_cannot_bypass_exclusions() {
        let temp = tempfile::tempdir().expect("temp dir");
        let real = temp.path().join("real");
        let nested = real.join("nested");
        std::fs::create_dir_all(&nested).expect("create dirs");
        let target = real.join("target.txt");
        std::fs::write(&target, b"content").expect("write file");

        let canonical = strip_verbatim(&target.canonicalize().expect("canonicalize target"));
        let pattern = canonical.to_string_lossy().into_owned();
        let exclusions = set(&[&pattern]);

        // `..` traversal of an existing path.
        let dotted = nested.join("..").join("target.txt");
        assert_eq!(exclusions.matched_pattern(&dotted), Some(pattern.as_str()));

        // A symlink/junction to the real directory, when the platform allows
        // creating one.
        let link = temp.path().join("link");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link).expect("create symlink");
            assert_eq!(
                exclusions.matched_pattern(&link.join("target.txt")),
                Some(pattern.as_str())
            );
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_dir(&real, &link).is_ok() {
                assert_eq!(
                    exclusions.matched_pattern(&link.join("target.txt")),
                    Some(pattern.as_str())
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_prefixes_are_stripped() {
        let exclusions = set(&[r"C:\Data\excluded.txt"]);

        assert!(exclusions.is_excluded(Path::new(r"\\?\C:\Data\excluded.txt")));
        assert!(!exclusions.is_excluded(Path::new(r"\\?\C:\Data\other.txt")));
    }

    #[test]
    fn first_matching_pattern_is_returned() {
        let temp = tempfile::tempdir().expect("temp dir");
        let broad = pattern_under(temp.path(), "**");
        let exact = pattern_under(temp.path(), "excluded.txt");
        let exclusions = set(&[&broad, &exact]);

        assert_eq!(
            exclusions.matched_pattern(&temp.path().join("excluded.txt")),
            Some(broad.as_str())
        );
    }

    #[test]
    fn broad_patterns_produce_warnings() {
        let exclusions = set(&[r"C:\**", r"C:\ProgramData\Vendor\*"]);
        let warnings = exclusions.warnings();

        assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
        assert!(warnings[0].contains(r"C:\**"));
        assert!(warnings[0].contains("drive root"));
    }

    #[test]
    fn executable_wildcards_produce_warnings() {
        let exclusions = set(&[r"**\*.exe"]);
        let warnings = exclusions.warnings();

        assert_eq!(warnings.len(), 1, "warnings: {warnings:?}");
        assert!(warnings[0].contains(r"**\*.exe"));
        assert!(warnings[0].contains("executable"), "warnings: {warnings:?}");
    }

    #[test]
    fn normal_patterns_have_no_warnings() {
        let exclusions = set(&[r"C:\ProgramData\Vendor\*", r"**\node_modules\**"]);
        assert!(exclusions.warnings().is_empty());
    }

    #[test]
    fn empty_set_matches_nothing() {
        let exclusions = ExclusionSet::compile(&[]).expect("empty set compiles");

        assert!(!exclusions.is_excluded(Path::new(r"C:\Windows\System32\kernel32.dll")));
        assert!(exclusions.patterns().is_empty());
        assert!(exclusions.warnings().is_empty());
    }
}
