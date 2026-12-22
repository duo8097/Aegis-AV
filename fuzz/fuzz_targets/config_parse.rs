#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Configuration files are untrusted input; parsing must never panic.
    let _ = serde_json::from_slice::<aegis_common::Config>(data);
});
