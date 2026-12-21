//! Process-level tests for the `aegis` binary.
//!
//! These run the executable built by Cargo (`CARGO_BIN_EXE_aegis`), so they
//! exercise the real argument parsing, configuration loading and exit codes.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;

/// Documented exit codes of the CLI contract.
const SUCCESS: i32 = 0;
const ERROR: i32 = 1;
const USAGE: i32 = 2;
const NOT_IMPLEMENTED: i32 = 3;

fn aegis() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aegis"))
}

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir().expect("temporary directory should be created")
}

/// Write `contents` to `aegis.json` inside `dir` and return its path.
fn write_config(dir: &Path, contents: &str) -> PathBuf {
    let path = dir.join("aegis.json");
    std::fs::write(&path, contents).expect("configuration should be written");
    path
}

#[test]
fn version_exits_successfully() {
    aegis()
        .arg("version")
        .assert()
        .code(SUCCESS)
        .stdout(predicate::str::contains(format!(
            "aegis {}",
            env!("CARGO_PKG_VERSION")
        )));
}

#[test]
fn scan_reports_not_implemented() {
    let dir = tempdir();
    aegis()
        .current_dir(dir.path())
        .args(["scan", "samples"])
        .assert()
        .code(NOT_IMPLEMENTED)
        .stderr(predicate::str::contains("not implemented"))
        .stderr(predicate::str::contains("samples"));
}

#[test]
fn scan_without_path_is_a_usage_error() {
    aegis()
        .arg("scan")
        .assert()
        .code(USAGE)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn unknown_subcommand_is_a_usage_error() {
    aegis().arg("frobnicate").assert().code(USAGE);
}

#[test]
fn config_check_with_valid_file_prints_json() {
    let dir = tempdir();
    let path = write_config(dir.path(), r#"{"log_level": "debug"}"#);

    aegis()
        .arg("--config")
        .arg(&path)
        .args(["config", "check"])
        .assert()
        .code(SUCCESS)
        .stdout(predicate::str::contains("\"log_level\": \"debug\""));
}

#[test]
fn config_check_with_relative_data_dir_is_an_error() {
    let dir = tempdir();
    let path = write_config(dir.path(), r#"{"data_dir": "relative/path"}"#);

    aegis()
        .arg("--config")
        .arg(&path)
        .args(["config", "check"])
        .assert()
        .code(ERROR)
        .stderr(predicate::str::contains("absolute"));
}

#[test]
fn explicit_missing_config_is_an_error() {
    let dir = tempdir();
    let path = dir.path().join("missing.json");

    aegis()
        .arg("--config")
        .arg(&path)
        .args(["config", "check"])
        .assert()
        .code(ERROR)
        .stderr(predicate::str::contains(
            "failed to read configuration file",
        ));
}

#[test]
fn missing_default_config_falls_back_to_defaults() {
    let dir = tempdir();

    aegis()
        .current_dir(dir.path())
        .args(["config", "check"])
        .assert()
        .code(SUCCESS)
        .stdout(predicate::str::contains("\"log_level\": \"info\""));
}

#[test]
fn malformed_default_config_is_an_error() {
    let dir = tempdir();
    write_config(dir.path(), "{ not json");

    aegis()
        .current_dir(dir.path())
        .args(["config", "check"])
        .assert()
        .code(ERROR)
        .stderr(predicate::str::contains(
            "failed to parse configuration file",
        ));
}

#[test]
fn version_bypasses_a_malformed_config() {
    let dir = tempdir();
    let path = write_config(dir.path(), "{ not json");

    aegis()
        .arg("--config")
        .arg(&path)
        .arg("version")
        .assert()
        .code(SUCCESS)
        .stdout(predicate::str::contains("aegis "));
}

#[test]
fn version_bypasses_a_missing_config() {
    let dir = tempdir();
    let path = dir.path().join("missing.json");

    aegis()
        .arg("--config")
        .arg(&path)
        .arg("version")
        .assert()
        .code(SUCCESS)
        .stdout(predicate::str::contains("aegis "));
}
