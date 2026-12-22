//! File and directory scanning.

pub mod scan;
pub mod walk;

pub use scan::{hash_bytes, scan_path, ScanError, ScanReport};
pub use walk::{walk, WalkEntry, WalkEntryKind, WalkError, WalkOptions};
