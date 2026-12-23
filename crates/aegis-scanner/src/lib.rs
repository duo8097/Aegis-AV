//! File and directory scanning.

pub mod cache;
pub mod scan;
pub mod targets;
pub mod walk;

#[cfg(test)]
mod test_support;

pub use cache::{CachedEntry, ScanCache};
pub use scan::{hash_bytes, scan_path, ScanError, ScanReport};
pub use targets::{
    expand_environment, full_targets, parse_registry_command, quick_targets, registry_targets,
    resolve_quick_paths, ScanTarget, TargetError, TargetOrigin,
};
pub use walk::{walk, WalkEntry, WalkEntryKind, WalkError, WalkOptions};
