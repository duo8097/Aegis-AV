#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Filled in by the quarantine storage workstream: parsing untrusted
    // quarantine metadata must never panic.
    let _ = data;
});
