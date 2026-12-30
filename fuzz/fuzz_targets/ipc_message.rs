#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // IPC frames are untrusted local input; decoding must never panic or allocate unboundedly.
    let _ = aegis_service::ipc::codec::decode_frame::<aegis_service::ipc::Request>(data);
    let _ = aegis_service::ipc::codec::decode_frame::<aegis_service::ipc::Response>(data);
});