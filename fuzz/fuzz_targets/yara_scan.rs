#![no_main]

use std::path::Path;

use aegis_common::Sha256Digest;
use aegis_detection::engine::{Detector, ScanInput};
use aegis_detection::yara::{YaraDetector, YaraLimits};
use libfuzzer_sys::fuzz_target;

/// Small fixed rule set: one anchored pattern, one text pattern, one hex
/// pattern and a condition that inspects the scanned data.
const RULES: &[u8] = br#"
rule fuzz_mz {
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule fuzz_text {
    strings:
        $a = "fuzz"
        $b = "AEGIS" nocase
    condition:
        any of them
}

rule fuzz_hex {
    strings:
        $h = { 90 90 ?? C3 }
    condition:
        #h > 2
}
"#;

fuzz_target!(|data: &[u8]| {
    let Ok(detector) = YaraDetector::from_source(RULES, YaraLimits::default()) else {
        return;
    };
    let input = ScanInput {
        path: Path::new("fuzz-input"),
        data,
        sha256: Sha256Digest::from_bytes([0; 32]),
    };
    // Scanning arbitrary bytes must never panic.
    let _ = detector.detect(&input);
});
