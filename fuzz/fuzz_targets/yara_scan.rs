#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Filled in by the YARA workstream: scanning untrusted bytes must never
    // panic.
    let _ = data;
});
