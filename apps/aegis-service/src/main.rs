//! Aegis service entry point (M3 scaffold).
//!
//! Default mode is the Windows service host (not installed/wired here).
//! `--console` runs a minimal console placeholder for local development.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let console_mode = args.iter().any(|arg| arg == "--console");

    if console_mode {
        eprintln!("aegis-service: console mode (M3 scaffold) - no real SCM/pipe wired; exiting.");
        // Placeholder for a future console loop that would host the IPC server.
        return;
    }

    eprintln!(
        "aegis-service: M3 scaffold (service mode not wired in this build). \
         Use --console for the local placeholder."
    );
    std::process::exit(1);
}
