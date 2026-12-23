#![no_main]

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Validating an untrusted stored path must never panic and must never
    // accept an escaping path. The first line is the original path, the rest
    // (if any) is an explicit --to destination; both are lossy UTF-8.
    let text = String::from_utf8_lossy(data);
    let (original, destination) = match text.split_once('\n') {
        Some((original, destination)) => (original, Some(destination)),
        None => (text.as_ref(), None),
    };
    let original = PathBuf::from(original);
    let destination = destination.map(PathBuf::from);
    let _ = aegis_quarantine::restore::resolve_destination(&original, destination.as_deref());
});
