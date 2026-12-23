#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Audit records are untrusted file content: parsing one line must never
    // panic, whatever the bytes are.
    let _ = aegis_common::audit::parse_record(data);
});
