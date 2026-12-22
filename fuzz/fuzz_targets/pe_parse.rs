#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // PE files are untrusted input; the parser must never panic.
    let _ = aegis_heuristics::pe::parse(data);
});
