#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Filled in by the signature workstream: parsing an untrusted signature
    // record must never panic.
    let _ = data;
});
