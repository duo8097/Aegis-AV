//! Quick and full scan target resolution.
//!
//! The targets workstream owns this module (design sections 1 and 7).
//! Registry values are untrusted strings: they are parsed strictly before any
//! path is used, and registry access is read-only.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use aegis_common::win32::{self, RegistryHive};
use aegis_common::Config;
use thiserror::Error;
use tracing::warn;

/// Maximum number of `%VAR%` expansion passes over one path.
const MAX_EXPANSION_PASSES: usize = 8;

/// Maximum number of space-delimited prefixes tried for an unquoted registry
/// command. A 16 KiB command otherwise yields thousands of candidates, each
/// with its own allocation and environment expansion, and only the plausible
/// executable prefixes are ever checked for existence.
const MAX_PREFIX_CANDIDATES: usize = 64;

/// Windows `ERROR_MORE_DATA`: a registry value is larger than the fixed read
/// buffer used by `aegis-common::win32`.
const ERROR_MORE_DATA: i32 = 234;

/// NT object-manager prefix used by service `ImagePath` values.
const NT_PATH_PREFIX: &str = "\\??\\";

/// `Run`/`RunOnce` keys read by [`registry_targets`].
const RUN_KEYS: &[(RegistryHive, &str)] = &[
    (
        RegistryHive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        RegistryHive::CurrentUser,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    (
        RegistryHive::LocalMachine,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        RegistryHive::LocalMachine,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
];

/// Services key whose `ImagePath` values are read by [`registry_targets`].
const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";

/// Where a scan target came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOrigin {
    /// A default or configured quick-scan location.
    QuickDefault,
    /// A `Run`/`RunOnce` registry value.
    RegistryRun,
    /// A service `ImagePath` registry value.
    RegistryService,
    /// A fixed drive for a full scan.
    FullDrive,
    /// An explicitly configured root.
    Configured,
}

/// One resolved scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTarget {
    /// Absolute path to scan.
    pub path: PathBuf,
    /// Why it is scanned.
    pub origin: TargetOrigin,
}

/// Errors from target resolution.
#[derive(Debug, Error)]
pub enum TargetError {
    /// Filesystem failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Work scheduled for a later phase.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Expand `%VAR%` references in a path.
///
/// Names are matched case-insensitively and expansion is repeated for nested
/// references, bounded by [`MAX_EXPANSION_PASSES`]. Paths without `%` are
/// returned unchanged.
///
/// Returns `None` when a referenced variable is unset or the expansion is
/// empty.
#[must_use]
pub fn expand_environment(path: &Path) -> Option<PathBuf> {
    let text = path.to_str()?;
    if !text.contains('%') {
        return Some(path.to_path_buf());
    }

    let mut current = text.to_owned();
    for _ in 0..MAX_EXPANSION_PASSES {
        if !current.contains('%') {
            break;
        }
        let expanded = expand_once(&current)?;
        if expanded == current {
            break;
        }
        current = expanded;
    }

    if current.is_empty() {
        return None;
    }
    Some(PathBuf::from(current))
}

/// Resolve quick-scan targets.
///
/// Configured targets are expanded, must be absolute and existing, and are
/// skipped when they fall inside [`Config::data_dir`]. Registry-derived
/// executables are added when `include_registry` is true; that flag exists so
/// path resolution can be tested without touching the registry.
///
/// # Errors
/// Returns [`TargetError`] if the registry cannot be read.
pub fn resolve_quick_paths(
    config: &Config,
    include_registry: bool,
) -> Result<Vec<ScanTarget>, TargetError> {
    let mut targets = Vec::new();

    for target in &config.quick_scan_targets {
        let Some(path) = expand_environment(target) else {
            warn!(
                "skipping quick-scan target {}: environment variable is unset",
                target.display()
            );
            continue;
        };
        if !path.is_absolute() {
            warn!(
                "skipping quick-scan target {}: not an absolute path",
                path.display()
            );
            continue;
        }
        if is_under(&path, &config.data_dir) {
            continue;
        }
        if !path.exists() {
            warn!(
                "skipping quick-scan target {}: path does not exist",
                path.display()
            );
            continue;
        }
        push_target(&mut targets, path, TargetOrigin::QuickDefault);
    }

    if include_registry {
        for target in registry_targets()? {
            if is_under(&target.path, &config.data_dir) {
                continue;
            }
            push_target(&mut targets, target.path, target.origin);
        }
    }

    Ok(targets)
}

/// Resolve quick-scan targets, including registry-derived executables.
///
/// # Errors
/// Returns [`TargetError`] if targets cannot be resolved.
pub fn quick_targets(config: &Config) -> Result<Vec<ScanTarget>, TargetError> {
    resolve_quick_paths(config, true)
}

/// Resolve full-scan roots (fixed drives unless configured).
///
/// # Errors
/// Returns [`TargetError`] if drives cannot be enumerated.
pub fn full_targets(config: &Config) -> Result<Vec<ScanTarget>, TargetError> {
    let mut targets = Vec::new();

    if config.full_scan_roots.is_empty() {
        for root in win32::fixed_drive_roots()? {
            push_target(&mut targets, root, TargetOrigin::FullDrive);
        }
    } else {
        for root in &config.full_scan_roots {
            push_target(&mut targets, root.clone(), TargetOrigin::Configured);
        }
    }

    Ok(targets)
}

/// Registry-derived quick-scan targets (read-only).
///
/// Reads `Run`/`RunOnce` values from `HKCU` and `HKLM`, plus every service
/// `ImagePath`. Command lines are parsed by [`parse_registry_command`]; only
/// existing files are returned, deduplicated and tagged with their origin.
///
/// # Errors
/// Returns [`TargetError`] for registry errors other than missing keys and
/// unsupported platforms.
pub fn registry_targets() -> Result<Vec<ScanTarget>, TargetError> {
    let mut targets = Vec::new();

    for &(hive, key) in RUN_KEYS {
        match win32::registry_values(hive, key) {
            Ok(values) => {
                for value in values {
                    add_registry_command(&mut targets, &value.data, TargetOrigin::RegistryRun);
                }
            }
            Err(error) if is_skippable(&error) => {
                warn!("skipping registry key {key}: {error}");
            }
            Err(error) => return Err(error.into()),
        }
    }

    match win32::registry_subkeys(RegistryHive::LocalMachine, SERVICES_KEY) {
        Ok(names) => {
            for name in names {
                let key = format!("{SERVICES_KEY}\\{name}");
                match win32::registry_string(RegistryHive::LocalMachine, &key, "ImagePath") {
                    Ok(Some(command)) => {
                        add_registry_command(&mut targets, &command, TargetOrigin::RegistryService)
                    }
                    Ok(None) => {}
                    Err(error) if is_skippable(&error) => {
                        warn!("skipping service key {key}: {error}");
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Err(error) if is_skippable(&error) => {
            warn!("skipping registry key {SERVICES_KEY}: {error}");
        }
        Err(error) => return Err(error.into()),
    }

    Ok(targets)
}

/// Parse a registry command line (`Run` value or service `ImagePath`) into
/// candidate executable paths.
///
/// Handles quotes, trailing arguments, `\??\` prefixes and `%VAR%` expansion;
/// the result is untrusted and must still pass protected-path and exclusion
/// checks. Only absolute paths without NUL are returned, deduplicated and in
/// full-to-shortest order.
#[must_use]
pub fn parse_registry_command(command: &str) -> Vec<PathBuf> {
    let command = command.trim();
    if command.is_empty() {
        return Vec::new();
    }
    let Some(tokens) = tokenize(command) else {
        return Vec::new();
    };
    if tokens.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<String> = Vec::new();
    if command.starts_with('"') {
        // Quotes delimit the executable exactly; everything else is arguments.
        let Some(token) = tokens.first() else {
            return Vec::new();
        };
        if token.is_empty() {
            return Vec::new();
        }
        candidates.push(token.clone());
    } else {
        // Unquoted: the path may itself contain spaces, so every
        // space-delimited prefix (full command down to the first token) is a
        // candidate. A later existence check selects the real one. The walk
        // is capped by [`MAX_PREFIX_CANDIDATES`] so a long untrusted command
        // cannot multiply the work.
        let mut end = command.len();
        for _ in 0..MAX_PREFIX_CANDIDATES {
            let Some(raw_prefix) = command.get(..end) else {
                break;
            };
            let prefix = raw_prefix.trim_end();
            if !prefix.is_empty() {
                candidates.push(prefix.to_owned());
            }
            let Some(space) = prefix.rfind(char::is_whitespace) else {
                break;
            };
            end = space;
        }
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        let Some(path) = normalize_candidate(&candidate) else {
            continue;
        };
        if paths.contains(&path) {
            continue;
        }
        paths.push(path);
    }
    paths
}

/// Expand one path candidate and reject anything unsafe to scan.
fn normalize_candidate(candidate: &str) -> Option<PathBuf> {
    let candidate = strip_nt_prefix(candidate);
    let path = expand_environment(Path::new(candidate))?;
    if path.as_os_str().is_empty() {
        return None;
    }
    if path.to_string_lossy().contains('\0') {
        return None;
    }
    // Registry values are attacker-controlled: a UNC path (`\\server\share`)
    // would make the elevated scanner stat it — leaking its NTLMv2 credentials
    // to the server — and `\\?\`/`\\.\` spell the same remote or device
    // namespaces under another prefix. None of them may become a scan target.
    let text = path.to_string_lossy();
    if text.starts_with(r"\\") || text.starts_with("//") {
        return None;
    }
    if !is_absolute_candidate(&path) {
        return None;
    }
    Some(path)
}

/// Strip the NT object-manager prefix from a command path.
fn strip_nt_prefix(path: &str) -> &str {
    path.strip_prefix(NT_PATH_PREFIX).unwrap_or(path)
}

/// One `%VAR%` expansion pass.
///
/// Returns `None` when a variable is unset. An unterminated `%` is kept
/// literally, like `ExpandEnvironmentStrings`.
fn expand_once(text: &str) -> Option<String> {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;

    loop {
        let Some(percent) = rest.find('%') else {
            output.push_str(rest);
            return Some(output);
        };
        output.push_str(rest.get(..percent)?);
        let after = rest.get(percent + 1..)?;
        let Some(end) = after.find('%') else {
            output.push_str(rest.get(percent..)?);
            return Some(output);
        };
        let name = after.get(..end)?;
        if name.is_empty() {
            output.push('%');
        } else {
            let value = env_var(name)?;
            output.push_str(&value.to_string_lossy());
        }
        rest = after.get(end + 1..)?;
    }
}

/// Look up an environment variable case-insensitively.
///
/// `std::env::var_os` is already case-insensitive on Windows; the fallback
/// keeps the documented behavior on other platforms.
fn env_var(name: &str) -> Option<OsString> {
    if let Some(value) = std::env::var_os(name) {
        return Some(value);
    }
    std::env::vars_os().find_map(|(key, value)| {
        key.to_str()
            .is_some_and(|key| key.eq_ignore_ascii_case(name))
            .then_some(value)
    })
}

/// Split a command line into tokens, respecting double quotes.
///
/// Returns `None` for an unterminated quote.
fn tokenize(command: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_quotes = false;

    for character in command.chars() {
        match character {
            '"' => {
                in_quotes = !in_quotes;
                in_token = true;
            }
            character if character.is_whitespace() && !in_quotes => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            character => {
                current.push(character);
                in_token = true;
            }
        }
    }

    if in_quotes {
        return None;
    }
    if in_token {
        tokens.push(current);
    }
    Some(tokens)
}

/// Whether `path` is absolute using Windows path rules.
///
/// The manual drive/UNC checks keep the behavior identical when tests run on a
/// non-Windows host.
fn is_absolute_candidate(path: &Path) -> bool {
    if path.is_absolute() {
        return true;
    }
    let Some(text) = path.to_str() else {
        return false;
    };
    let bytes = text.as_bytes();
    let drive = bytes.len() >= 3
        && bytes
            .first()
            .copied()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.get(1).copied() == Some(b':')
        && matches!(bytes.get(2).copied(), Some(b'\\' | b'/'));
    let unc = text.starts_with("\\\\") || text.starts_with("//");
    drive || unc
}

/// Add parsed registry command candidates that exist as files.
fn add_registry_command(targets: &mut Vec<ScanTarget>, command: &str, origin: TargetOrigin) {
    for path in parse_registry_command(command) {
        if !path.is_file() {
            continue;
        }
        push_target(targets, path, origin);
    }
}

/// Push a target unless its path is already present.
fn push_target(targets: &mut Vec<ScanTarget>, path: PathBuf, origin: TargetOrigin) {
    if targets.iter().any(|target| target.path == path) {
        return;
    }
    targets.push(ScanTarget { path, origin });
}

/// Whether `path` is `root` or below it, compared lexically.
///
/// Comparison is case-insensitive on Windows and component-aware, so
/// `C:\data2` is not inside `C:\data`. `.` and `..` are resolved textually
/// first: `C:\ProgramData\Other\..\Aegis\x.exe` is still inside
/// `C:\ProgramData\Aegis` even though the raw string does not start with it.
fn is_under(path: &Path, root: &Path) -> bool {
    let path = path_key(path);
    let root = path_key(root);
    if path == root {
        return true;
    }
    if root.is_empty() || !path.starts_with(root.as_str()) {
        return false;
    }
    root.ends_with('\\') || path.as_bytes().get(root.len()) == Some(&b'\\')
}

/// Normalize a path for lexical containment checks.
fn path_key(path: &Path) -> String {
    let mut text = normalize_lexically(path)
        .to_string_lossy()
        .replace('/', "\\");
    #[cfg(windows)]
    {
        text = text.to_lowercase();
    }
    while text.len() > 3 && text.ends_with('\\') {
        text.pop();
    }
    text
}

/// Resolve `.` and `..` components without accessing the file system.
///
/// A `..` never climbs above a root (`C:\..\Windows` is `C:\Windows`); on a
/// relative path with nothing left to pop it is kept, since it would really
/// climb there.
fn normalize_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() && !normalized.has_root() {
                    normalized.push(component.as_os_str());
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

/// A missing key, an unsupported platform and one oversized value are not
/// target errors.
///
/// `registry_values`/`registry_string` return `ERROR_MORE_DATA` when a value
/// is larger than their fixed buffer. Treating that as fatal would let a
/// single oversized `HKCU` value disable the whole quick scan, so it is
/// skipped with a warning like a missing key. Because `win32` owns the
/// enumeration loop, the rest of that one key stops at the oversized value.
fn is_skippable(error: &std::io::Error) -> bool {
    let oversized = error.raw_os_error() == Some(ERROR_MORE_DATA)
        || error.kind() == std::io::ErrorKind::InvalidData;
    oversized
        || matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::Unsupported
        )
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    /// Environment variables are process-global; environment tests serialize.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn env_lock() -> MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sets an environment variable for the lifetime of the guard.
    struct EnvGuard {
        key: &'static str,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            std::env::set_var(key, value);
            Self { key }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            std::env::remove_var(self.key);
        }
    }

    #[test]
    fn expand_environment_leaves_plain_paths_unchanged() {
        let path = Path::new(r"C:\plain\path");
        assert_eq!(expand_environment(path), Some(PathBuf::from(path)));
    }

    #[test]
    fn expand_environment_expands_case_insensitively() {
        let _lock = env_lock();
        let _guard = EnvGuard::set("AEGIS_TARGETS_EXPAND_ROOT", r"C:\root");

        assert_eq!(
            expand_environment(Path::new(r"%AEGIS_TARGETS_EXPAND_ROOT%\sub")),
            Some(PathBuf::from(r"C:\root\sub"))
        );
        assert_eq!(
            expand_environment(Path::new(r"%aegis_targets_expand_root%\sub")),
            Some(PathBuf::from(r"C:\root\sub"))
        );
    }

    #[test]
    fn expand_environment_expands_nested_variables() {
        let _lock = env_lock();
        let _inner = EnvGuard::set("AEGIS_TARGETS_NESTED_INNER", r"C:\base");
        let _outer = EnvGuard::set(
            "AEGIS_TARGETS_NESTED_OUTER",
            r"%AEGIS_TARGETS_NESTED_INNER%\inner",
        );

        assert_eq!(
            expand_environment(Path::new(r"%AEGIS_TARGETS_NESTED_OUTER%")),
            Some(PathBuf::from(r"C:\base\inner"))
        );
    }

    #[test]
    fn expand_environment_rejects_unset_and_empty() {
        let _lock = env_lock();
        assert_eq!(
            expand_environment(Path::new(r"%AEGIS_TARGETS_UNSET_VARIABLE%")),
            None
        );

        let _empty = EnvGuard::set("AEGIS_TARGETS_EMPTY_VARIABLE", "");
        assert_eq!(
            expand_environment(Path::new(r"%AEGIS_TARGETS_EMPTY_VARIABLE%")),
            None
        );
    }

    #[test]
    fn expand_environment_keeps_unterminated_percent() {
        assert_eq!(
            expand_environment(Path::new(r"C:\100%")),
            Some(PathBuf::from(r"C:\100%"))
        );
    }

    #[test]
    fn expand_environment_is_bounded_for_cycles() {
        let _lock = env_lock();
        let _a = EnvGuard::set("AEGIS_TARGETS_CYCLE_A", r"%AEGIS_TARGETS_CYCLE_B%");
        let _b = EnvGuard::set("AEGIS_TARGETS_CYCLE_B", r"%AEGIS_TARGETS_CYCLE_A%");

        let expanded = expand_environment(Path::new(r"%AEGIS_TARGETS_CYCLE_A%"));
        assert!(expanded.is_some_and(|path| path.to_string_lossy().contains('%')));
    }

    #[test]
    fn parse_registry_command_handles_quoted_paths() {
        let targets = parse_registry_command(r#""C:\Program Files\App\app.exe" -k"#);
        assert_eq!(
            targets,
            vec![PathBuf::from(r"C:\Program Files\App\app.exe")]
        );
    }

    #[test]
    fn parse_registry_command_splits_unquoted_prefixes() {
        let targets = parse_registry_command(r"C:\Program Files\x.exe -k");
        assert!(targets.contains(&PathBuf::from(r"C:\Program Files\x.exe")));
        assert!(targets.contains(&PathBuf::from(r"C:\Program")));
        assert!(targets.contains(&PathBuf::from(r"C:\Program Files\x.exe -k")));
    }

    #[test]
    fn parse_registry_command_strips_nt_prefix() {
        let targets = parse_registry_command(r"\??\C:\Windows\System32\evil.exe -x");
        assert!(targets.contains(&PathBuf::from(r"C:\Windows\System32\evil.exe")));
        assert!(targets
            .iter()
            .all(|path| !path.to_string_lossy().starts_with(r"\??\")));
    }

    #[test]
    fn parse_registry_command_expands_environment() {
        let _lock = env_lock();
        let _guard = EnvGuard::set("AEGIS_TARGETS_COMMAND_ROOT", r"C:\Tools");

        let targets = parse_registry_command(r"%AEGIS_TARGETS_COMMAND_ROOT%\scan.exe -a");
        assert!(targets.contains(&PathBuf::from(r"C:\Tools\scan.exe")));
    }

    #[test]
    fn parse_registry_command_rejects_unterminated_quote() {
        assert!(parse_registry_command(r#""C:\Program Files\app.exe"#).is_empty());
    }

    #[test]
    fn parse_registry_command_rejects_nul() {
        assert!(parse_registry_command("C:\\evil.exe\0 -x").is_empty());
        assert!(parse_registry_command("\"C:\\evil.exe\0\" -x").is_empty());
    }

    #[test]
    fn parse_registry_command_rejects_unc_and_device_paths() {
        // A standard-user Run key can point the elevated scanner at a remote
        // share: stat-ing it leaks the administrator's NTLMv2 credentials to
        // the attacker's server, and dead servers add an SMB timeout per
        // prefix candidate. Device namespaces are rejected with them.
        for command in [
            r"\\evil\share\p.exe",
            r"\\127.0.0.1\c$\p.exe -k",
            r"//evil/share/p.exe",
            r"\\?\C:\Windows\System32\p.exe",
            r"\\.\PhysicalDrive0",
            r"\\localhost\c$\Windows\System32\rundll32.exe",
        ] {
            assert!(
                parse_registry_command(command).is_empty(),
                "{command} must not become a scan target"
            );
        }
    }

    #[test]
    fn parse_registry_command_rejects_empty_and_relative() {
        assert!(parse_registry_command("").is_empty());
        assert!(parse_registry_command("   ").is_empty());
        assert!(parse_registry_command("notepad.exe -k").is_empty());
    }

    #[test]
    fn parse_registry_command_deduplicates() {
        let targets = parse_registry_command(r"C:\a.exe C:\a.exe");
        assert_eq!(
            targets
                .iter()
                .filter(|path| path.as_path() == Path::new(r"C:\a.exe"))
                .count(),
            1
        );
    }

    #[test]
    fn parse_registry_command_bounds_prefix_candidates() {
        // A 16 KiB unquoted command used to produce ~8k candidates and 67 MB
        // of prefix strings.
        let command = format!(r"C:\Tools\a.exe{}", " -x".repeat(6000));
        assert!(command.len() > 16_000);

        let started = std::time::Instant::now();
        let targets = parse_registry_command(&command);
        let elapsed = started.elapsed();

        assert!(
            targets.len() <= MAX_PREFIX_CANDIDATES,
            "expected at most {MAX_PREFIX_CANDIDATES} candidates, got {}",
            targets.len()
        );
        assert!(
            targets
                .first()
                .is_some_and(|path| path.to_string_lossy() == command),
            "the full command stays the first candidate"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "parsing a 16 KiB command took {elapsed:?}"
        );
    }

    #[test]
    fn is_under_resolves_dot_and_dotdot_components() {
        fn joined(parts: &[&str]) -> PathBuf {
            let mut path = PathBuf::new();
            for part in parts {
                path.push(part);
            }
            path
        }

        let data = joined(&["ProgramData", "Aegis"]);
        assert!(is_under(
            &joined(&["ProgramData", "Aegis", "quarantine", "x.exe"]),
            &data
        ));
        // The raw string does not start with the root, but the resolved path
        // does.
        assert!(is_under(
            &joined(&["ProgramData", "Other", "..", "Aegis", "quarantine", "x.exe"]),
            &data
        ));
        assert!(is_under(
            &joined(&["ProgramData", ".", "Aegis", "state", "file.db"]),
            &data
        ));
        assert!(!is_under(
            &joined(&["ProgramData", "Aegis2", "x.exe"]),
            &data
        ));
        assert!(!is_under(
            &joined(&["ProgramData", "Other", "x.exe"]),
            &data
        ));
        // A leading `..` on a relative path is kept: it really climbs.
        assert!(!is_under(&joined(&["..", "Aegis", "x.exe"]), &data));
    }

    #[test]
    fn is_skippable_treats_oversized_registry_values_as_warnings() {
        assert!(is_skippable(&std::io::Error::from_raw_os_error(
            ERROR_MORE_DATA
        )));
        assert!(is_skippable(&std::io::Error::from(
            std::io::ErrorKind::InvalidData
        )));
        assert!(is_skippable(&std::io::Error::from(
            std::io::ErrorKind::NotFound
        )));
        assert!(is_skippable(&std::io::Error::from(
            std::io::ErrorKind::Unsupported
        )));
        assert!(!is_skippable(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
    }

    #[test]
    fn resolve_quick_paths_filters_missing_excluded_and_relative() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let file = root.join("a.exe");
        std::fs::write(&file, b"sample").unwrap();
        let sub = root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let data = root.join("data");
        std::fs::create_dir(&data).unwrap();

        let config = Config {
            data_dir: data.clone(),
            quick_scan_targets: vec![
                file.clone(),
                sub.clone(),
                file.clone(),
                data,
                root.join("missing"),
                PathBuf::from(r"relative\dir"),
            ],
            ..Config::default()
        };

        let targets = resolve_quick_paths(&config, false).unwrap();
        assert_eq!(
            targets,
            vec![
                ScanTarget {
                    path: file,
                    origin: TargetOrigin::QuickDefault,
                },
                ScanTarget {
                    path: sub,
                    origin: TargetOrigin::QuickDefault,
                },
            ]
        );
    }

    #[test]
    fn resolve_quick_paths_expands_environment() {
        let _lock = env_lock();
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let file = root.join("tool.exe");
        std::fs::write(&file, b"sample").unwrap();
        let root_text = root.to_str().unwrap().to_owned();
        let _guard = EnvGuard::set("AEGIS_TARGETS_QUICK_ROOT", &root_text);

        let config = Config {
            data_dir: root.join("data"),
            quick_scan_targets: vec![PathBuf::from(r"%AEGIS_TARGETS_QUICK_ROOT%\tool.exe")],
            ..Config::default()
        };

        let targets = resolve_quick_paths(&config, false).unwrap();
        assert_eq!(
            targets,
            vec![ScanTarget {
                path: file,
                origin: TargetOrigin::QuickDefault,
            }]
        );
    }

    #[test]
    fn full_targets_uses_configured_roots() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("scan");
        std::fs::create_dir(&root).unwrap();

        let config = Config {
            full_scan_roots: vec![root.clone(), root.clone()],
            ..Config::default()
        };

        assert_eq!(
            full_targets(&config).unwrap(),
            vec![ScanTarget {
                path: root,
                origin: TargetOrigin::Configured,
            }]
        );
    }
}
