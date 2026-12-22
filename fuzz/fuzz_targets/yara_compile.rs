#![no_main]

use aegis_detection::yara::compile_rules;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Untrusted rule text must be rejected cleanly, never panic.
    let _ = compile_rules(data);
});
