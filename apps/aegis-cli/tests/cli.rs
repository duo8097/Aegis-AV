//! Process-level tests for the `aegis` binary.
//!
//! These run the executable built by Cargo (`CARGO_BIN_EXE_aegis`), so they
//! exercise the real argument parsing, configuration loading and exit codes.

use std::path::{Path, PathBuf};

use aegis_common::{Confidence, Severity};
use aegis_signatures::{SignatureDatabaseBuilder, SignatureRecord};
use assert_cmd::Command;
use predicates::prelude::*;

/// Documented exit codes of the CLI contract.
const SUCCESS: i32 = 0;
const ERROR: i32 = 1;
const USAGE: i32 = 2;
const MALICIOUS: i32 = 4;
const INCOMPLETE: i32 = 5;

/// Debug-only bypass of the privileged source checks: these tests run the
/// binary against user-owned temp directories, which can never pass the
/// SYSTEM/Administrators verification. Release builds ignore the variable.
const PRIVILEGED_SOURCE_BYPASS: &str = "AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR";

fn aegis() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegis"));
    command.env(PRIVILEGED_SOURCE_BYPASS, "1");
    command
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

/// EICAR, assembled from fragments so no complete test string is committed.
const EICAR: &str = concat!(
    "X5O!P%@AP[4\\P",
    "ZX54(P^)7CC)7}$EICAR-",
    "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);

/// Build a signature database in `dir` from `records` and return its path.
fn write_database(dir: &Path, records: Vec<SignatureRecord>) -> PathBuf {
    let path = dir.join("signatures.db");
    let manifest = aegis_detection::bootstrap::sidecar_manifest_path(&path);
    let mut builder = SignatureDatabaseBuilder::new("test-1", "tests");
    for record in records {
        builder.insert(record).expect("insert signature");
    }
    builder
        .build_with_manifest(&path, &manifest)
        .expect("build signature database");
    path
}

fn eicar_record() -> SignatureRecord {
    SignatureRecord {
        sha256: aegis_scanner::hash_bytes(EICAR.as_bytes()),
        name: "EICAR-Test-File".to_owned(),
        severity: Severity::High,
        confidence: Confidence::new(90),
        source: "tests".to_owned(),
        first_seen: None,
        last_verified: None,
    }
}

/// Create a `samples` directory containing `name` and return both paths.
fn sample(dir: &Path, name: &str, contents: &[u8]) -> (PathBuf, PathBuf) {
    let samples = dir.join("samples");
    std::fs::create_dir_all(&samples).expect("create samples directory");
    std::fs::write(samples.join(name), contents).expect("write sample");
    (samples, dir.join("signatures.db"))
}

/// Create a symbolic link to `target`, or return the platform error.
fn file_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        Err(std::io::Error::other("symbolic links are unsupported"))
    }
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
fn scan_detects_eicar_and_exits_malicious() {
    let dir = tempdir();
    let (samples, database) = sample(dir.path(), "eicar.com", EICAR.as_bytes());
    write_database(dir.path(), vec![eicar_record()]);
    let config = write_config(
        dir.path(),
        &serde_json::json!({
            "signature_db": database,
            "data_dir": dir.path().join("data"),
        })
        .to_string(),
    );

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&samples)
        .assert()
        .code(MALICIOUS)
        .stdout(predicate::str::contains("malicious"));
}

#[test]
fn scan_clean_file_succeeds() {
    let dir = tempdir();
    let (samples, database) = sample(dir.path(), "harmless.txt", b"harmless fixture");
    write_database(dir.path(), Vec::new());
    let config = write_config(
        dir.path(),
        &serde_json::json!({
            "signature_db": database,
            "data_dir": dir.path().join("data"),
        })
        .to_string(),
    );

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&samples)
        .assert()
        .code(SUCCESS)
        .stdout(predicate::str::contains("clean"));
}

#[test]
fn scan_oversized_file_is_incomplete() {
    let dir = tempdir();
    let (samples, database) = sample(dir.path(), "large.bin", &[0u8; 64]);
    write_database(dir.path(), Vec::new());
    let config = write_config(
        dir.path(),
        &serde_json::json!({
            "signature_db": database,
            "data_dir": dir.path().join("data"),
            "max_file_size": 8,
            "max_analysis_size": 4,
            "memory_budget": 16,
        })
        .to_string(),
    );

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&samples)
        .assert()
        .code(INCOMPLETE)
        .stdout(predicate::str::contains("skipped"));
}

#[test]
fn scan_file_above_analysis_limit_is_incomplete() {
    let dir = tempdir();
    let (samples, database) = sample(dir.path(), "medium.bin", &[0u8; 16]);
    write_database(dir.path(), Vec::new());
    let config = write_config(
        dir.path(),
        &serde_json::json!({
            "signature_db": database,
            "data_dir": dir.path().join("data"),
            "max_file_size": 64,
            "max_analysis_size": 4,
            "memory_budget": 16,
        })
        .to_string(),
    );

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&samples)
        .assert()
        .code(INCOMPLETE)
        .stdout(predicate::str::contains("partial"));
}

#[test]
fn scan_signature_above_analysis_limit_exits_malicious() {
    let dir = tempdir();
    // Sixteen bytes: hashed, but above the four-byte analysis limit.
    let contents = [0x41u8; 16];
    let (samples, database) = sample(dir.path(), "medium.bin", &contents);
    write_database(
        dir.path(),
        vec![SignatureRecord {
            sha256: aegis_scanner::hash_bytes(&contents),
            name: "Above-Limit".to_owned(),
            severity: Severity::High,
            confidence: Confidence::new(90),
            source: "tests".to_owned(),
            first_seen: None,
            last_verified: None,
        }],
    );
    let config = write_config(
        dir.path(),
        &serde_json::json!({
            "signature_db": database,
            "data_dir": dir.path().join("data"),
            "max_file_size": 64,
            "max_analysis_size": 4,
            "memory_budget": 16,
        })
        .to_string(),
    );

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&samples)
        .assert()
        .code(MALICIOUS)
        .stdout(predicate::str::contains("malicious"));
}

#[cfg_attr(
    windows,
    ignore = "link creation may be denied on Windows; CI runs ignored tests"
)]
#[test]
fn scan_of_an_excluded_symlink_root_is_incomplete() {
    let dir = tempdir();
    let target = dir.path().join("target.txt");
    std::fs::write(&target, b"data").expect("write target");
    let link = dir.path().join("link.txt");
    file_symlink(&target, &link).expect("this test requires link-creation rights");

    write_database(dir.path(), Vec::new());
    let config = write_config(
        dir.path(),
        &serde_json::json!({
            "signature_db": dir.path().join("signatures.db"),
            "data_dir": dir.path().join("data"),
        })
        .to_string(),
    );

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&link)
        .assert()
        .code(INCOMPLETE)
        .stdout(predicate::str::contains("skipped"));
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

#[test]
fn hash_list_tool_end_to_end_detects_eicar_and_clean() {
    let dir = tempdir();
    let samples = dir.path().join("samples");
    std::fs::create_dir_all(&samples).expect("create samples directory");
    let eicar = samples.join("eicar.com");
    let clean = samples.join("clean.txt");
    std::fs::write(&eicar, EICAR).expect("write EICAR sample");
    std::fs::write(&clean, b"harmless fixture").expect("write clean sample");

    // The dev tool reads a plain hash list; EICAR is generated above at runtime.
    let hashes = dir.path().join("hashes.txt");
    std::fs::write(
        &hashes,
        format!(
            "# dev hashes\n{}\n",
            aegis_scanner::hash_bytes(EICAR.as_bytes()).to_hex()
        ),
    )
    .expect("write hash list");

    let database = dir.path().join("signatures.db");
    let manifest = aegis_detection::bootstrap::sidecar_manifest_path(&database);
    let file = std::fs::File::open(&hashes).expect("open hash list");
    let imported = aegis_signatures::devtool::build_database_from_hash_list(
        std::io::BufReader::new(file),
        &database,
        &manifest,
    )
    .expect("build database from hash list");
    assert_eq!(imported, 1);

    let config = write_config(
        dir.path(),
        &serde_json::json!({
            "signature_db": database,
            "data_dir": dir.path().join("data"),
        })
        .to_string(),
    );

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&eicar)
        .assert()
        .code(MALICIOUS)
        .stdout(predicate::str::contains("malicious"));

    aegis()
        .arg("--config")
        .arg(&config)
        .arg("scan")
        .arg(&clean)
        .assert()
        .code(SUCCESS)
        .stdout(predicate::str::contains("clean"));
}
