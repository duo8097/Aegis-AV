#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The sidecar manifest is untrusted text: UTF-8 validation, line splitting,
    // hex digest parsing and integer parsing must never panic.
    let _ = aegis_signatures::DatabaseManifest::parse(data);
});
