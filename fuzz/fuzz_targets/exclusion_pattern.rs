#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Exclusion patterns are untrusted input; validation must never panic.
    let pattern = String::from_utf8_lossy(data);
    let _ = aegis_common::exclusions::validate_pattern(&pattern);
});
