#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;

/// A fixed absolute path so matching is exercised, not just parsing.
const FIXED_PATH: &str = r"C:\fuzz\aegis\fixed\path.txt";

fuzz_target!(|data: &[u8]| {
    // Exclusion patterns are untrusted input; validation and matching must
    // never panic.
    let pattern = String::from_utf8_lossy(data);
    let _ = aegis_common::exclusions::validate_pattern(&pattern);

    let patterns = [pattern.into_owned()];
    if let Ok(set) = aegis_common::exclusions::ExclusionSet::compile(&patterns) {
        let _ = set.matched_pattern(Path::new(FIXED_PATH));
        let _ = set.is_excluded(Path::new(FIXED_PATH));
        let _ = set.warnings();
        let _ = set.patterns();
    }
});
