#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Scan-worker messages cross a privilege boundary; decoding must never panic.
    let _ = aegis_service::scan_worker::decode_worker_msg::<aegis_service::scan_worker::WorkerScanRequest>(data);
    let _ = aegis_service::scan_worker::decode_worker_msg::<aegis_service::scan_worker::WorkerScanResponse>(data);
});