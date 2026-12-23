#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Filled in by the restore workstream: validating an untrusted stored path
    // must never panic and must never accept an escaping path.
    let _ = data;
});
