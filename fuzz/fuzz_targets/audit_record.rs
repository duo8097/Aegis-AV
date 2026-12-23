#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Filled in by the audit workstream: parsing and verifying an untrusted
    // audit record must never panic.
    let _ = data;
});
