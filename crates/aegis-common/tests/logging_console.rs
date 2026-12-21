//! Console-only logging path, covered in its own process because the global
//! subscriber can only be installed once per test binary.

use aegis_common::logging::{init, LoggingGuard};
use aegis_common::{AegisError, LogLevel};

#[test]
fn console_only_init_succeeds_once() {
    let guard: LoggingGuard = init(LogLevel::Info, None).expect("console-only init succeeds");

    // The console path must not install a file writer; a second init still
    // fails because the global subscriber is already set.
    let err = init(LogLevel::Info, None)
        .err()
        .expect("a second init must fail");
    assert!(
        matches!(err, AegisError::Logging(_)),
        "a second init must fail with AegisError::Logging, got {err:?}"
    );

    tracing::info!("console logging smoke test");
    drop(guard);
}
