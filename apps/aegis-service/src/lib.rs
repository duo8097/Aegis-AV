//! Aegis background service (M3).
//!
//! This crate hosts the service logic. OS-specific entry points live in
//! `main.rs`; the modules here are testable without installing a Windows
//! service.

pub mod host;
pub mod ipc;
pub mod process_monitor;
pub mod resource;
pub mod scan_worker;
pub mod scheduler;
pub mod service;
pub mod watch;
