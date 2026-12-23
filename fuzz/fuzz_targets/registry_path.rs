#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Registry command lines are untrusted strings; parsing must never panic.
    let command = String::from_utf8_lossy(data);
    let _ = aegis_scanner::parse_registry_command(&command);
});
