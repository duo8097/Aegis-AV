#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The object header frames every encrypted quarantine object. A malformed
    // header must be rejected, never panic, and never request an unbounded
    // chunk buffer (the parser caps the chunk size).
    let _ = aegis_quarantine::store::ObjectHeader::parse(data);

    // Prefixing the magic reaches the version/size/nonce validation that raw
    // random bytes almost never get past.
    let mut framed = b"AEGISQO1".to_vec();
    framed.extend_from_slice(data);
    let _ = aegis_quarantine::store::ObjectHeader::parse(&framed);

    // Detection metadata is JSON persisted in the state database next to the
    // item; it is parsed back when the CLI renders an item.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = aegis_quarantine::store::parse_detection_metadata(text);
    }
});
