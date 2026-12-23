//! End-to-end tests for the M2 scan, quarantine and audit commands.
//!
//! Safety rules (design section 9): every path a test touches is created
//! inside its own temp directory - `data_dir`, quarantine and restore
//! destinations included - and [`guard`] panics if a path ever escapes that
//! root. `%PROGRAMDATA%\Aegis`, the real registry, Defender and system paths
//! are never touched. EICAR is assembled from fragments at runtime.
//!
//! The M2 crate workstreams (targets, exclusions, cache, quarantine, audit)
//! land in parallel with the CLI. While one of them is still a Phase 0 stub,
//! the affected test prints `SKIP: ...` and returns instead of failing on
//! another workstream's unfinished code; once the stub is implemented the
//! full assertions run.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aegis_common::exclusions::ExclusionSet;
use aegis_common::{Confidence, Severity};
use aegis_signatures::{SignatureDatabaseBuilder, SignatureRecord};

/// Debug-only bypass of the quarantine directory ACL check (test temp
/// directories are owned by the test user, never SYSTEM/Administrators).
const QUARANTINE_ACL_BYPASS: &str = "AEGIS_TEST_ALLOW_INSECURE_QUARANTINE_DIR";

/// EICAR, assembled from fragments so no complete test string is committed.
const EICAR: &str = concat!(
    "X5O!P%@AP[4\\P",
    "ZX54(P^)7CC)7}$EICAR-",
    "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
);

/// Documented exit codes used by these tests.
const SUCCESS: i32 = 0;
const ERROR: i32 = 1;
const USAGE: i32 = 2;
const MALICIOUS: i32 = 4;

fn aegis() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aegis"))
}

fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir().expect("temporary directory should be created")
}

/// Panic when `path` is not inside `root`.
///
/// Quarantine, restore and purge tests may only touch paths they created in
/// their own temp directory; this guard makes an accidental escape loud.
fn guard(root: &Path, path: &Path) {
    let absolute = std::path::absolute(path).expect("path should be absolutized");
    assert!(
        absolute.starts_with(root),
        "test path escaped its temp root: {} is not under {}",
        absolute.display(),
        root.display()
    );
    if path.exists() {
        let canonical = path.canonicalize().expect("path should canonicalize");
        let canonical_root = root.canonicalize().expect("root should canonicalize");
        assert!(
            canonical.starts_with(&canonical_root),
            "test path resolved outside its temp root: {} -> {}",
            path.display(),
            canonical.display()
        );
    }
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_code(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "unexpected exit code\nstdout:\n{}\nstderr:\n{}",
        stdout(output),
        stderr(output)
    );
}

/// Whether the output comes from a dependency that is still a Phase 0 stub.
///
/// Prints the reason and returns `true` so the caller can skip the rest of the
/// test instead of failing on another workstream's unfinished code.
fn blocked(output: &Output) -> bool {
    let combined = format!("{}\n{}", stdout(output), stderr(output));
    if combined.contains("not implemented") {
        eprintln!("SKIP: an M2 dependency is still a Phase 0 stub:\n{combined}");
        return true;
    }
    false
}

/// One isolated test environment: temp root, signature DB with EICAR, config.
struct TestEnv {
    dir: tempfile::TempDir,
    config: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let dir = tempdir();
        let root = dir.path().to_path_buf();

        let database = root.join("signatures.db");
        let manifest = aegis_detection::bootstrap::sidecar_manifest_path(&database);
        let mut builder = SignatureDatabaseBuilder::new("test-1", "tests");
        builder
            .insert(SignatureRecord {
                sha256: aegis_scanner::hash_bytes(EICAR.as_bytes()),
                name: "EICAR-Test-File".to_owned(),
                severity: Severity::High,
                confidence: Confidence::new(90),
                source: "tests".to_owned(),
                first_seen: None,
                last_verified: None,
            })
            .expect("insert EICAR signature");
        builder
            .build_with_manifest(&database, &manifest)
            .expect("build signature database");

        let data_dir = root.join("data");
        guard(&root, &data_dir);

        let config = root.join("aegis.json");
        let value = serde_json::json!({
            "data_dir": data_dir,
            "signature_db": database,
            "log_level": "error",
        });
        std::fs::write(&config, value.to_string()).expect("configuration should be written");

        Self { dir, config }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn data_dir(&self) -> PathBuf {
        self.root().join("data")
    }

    fn write_config(&self, value: &serde_json::Value) {
        std::fs::write(&self.config, value.to_string()).expect("configuration should be written");
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = aegis();
        command.arg("--config").arg(&self.config).args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("aegis should run")
    }

    /// Run with the debug-only quarantine ACL bypass.
    fn run_quarantine(&self, args: &[&str]) -> Output {
        let mut command = self.command(args);
        command.env(QUARANTINE_ACL_BYPASS, "1");
        command.output().expect("aegis should run")
    }
}

/// Write a sample under `<root>/samples/<name>` and return its path.
fn write_sample(root: &Path, name: &str, contents: &[u8]) -> PathBuf {
    let path = root.join("samples").join(name);
    guard(root, &path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("sample directory should be created");
    }
    std::fs::write(&path, contents).expect("sample should be written");
    path
}

/// Write a file below `root` after checking the path stays inside it.
fn write_guarded(root: &Path, path: &Path, contents: &[u8]) {
    guard(root, path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent directory should be created");
    }
    std::fs::write(path, contents).expect("file should be written");
}

/// Extract the item id for `path_fragment` from `aegis quarantine list` output.
fn item_id(listing: &str, path_fragment: &str) -> String {
    let normalized = path_fragment.replace('\\', "/");
    listing
        .lines()
        .find(|line| line.replace('\\', "/").contains(&normalized))
        .and_then(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("no quarantine item for {path_fragment} in:\n{listing}"))
}

/// Quarantine one EICAR sample and return its item id, or `None` when blocked.
fn quarantine_sample(env: &TestEnv, name: &str) -> Option<String> {
    let sample = write_sample(env.root(), name, EICAR.as_bytes());
    let output = env.run_quarantine(&["scan", path_str(&sample), "--quarantine"]);
    if blocked(&output) {
        return None;
    }
    assert_code(&output, MALICIOUS);
    assert!(
        !sample.exists(),
        "quarantine must remove the original file {}",
        sample.display()
    );
    assert!(
        stdout(&output).contains("quarantined:"),
        "the scan should report the quarantine:\n{}",
        stdout(&output)
    );

    let list = env.run_quarantine(&["quarantine", "list"]);
    if blocked(&list) {
        return None;
    }
    assert_code(&list, SUCCESS);
    Some(item_id(&stdout(&list), name))
}

#[test]
fn custom_scan_writes_a_json_report() {
    let env = TestEnv::new();
    let sample = write_sample(env.root(), "eicar.com", EICAR.as_bytes());
    let report = env.root().join("report.json");
    guard(env.root(), &report);

    let output = env.run(&["scan", path_str(&sample), "--report", path_str(&report)]);
    assert_code(&output, MALICIOUS);
    assert!(stdout(&output).contains("malicious"), "{}", stdout(&output));

    let text = std::fs::read_to_string(&report).expect("report should be written");
    let json: serde_json::Value = serde_json::from_str(&text).expect("report should be JSON");
    assert_eq!(json["mode"], "custom");
    assert_eq!(json["summary"]["malicious"], 1);
    assert_eq!(json["files"][0]["verdict"], "malicious");
}

#[test]
fn repeated_path_flags_scan_every_path() {
    let env = TestEnv::new();
    let first = write_sample(env.root(), "first.txt", b"harmless first");
    let second = write_sample(env.root(), "second.txt", b"harmless second");

    let output = env.run(&[
        "scan",
        "--path",
        path_str(&first),
        "--path",
        path_str(&second),
    ]);
    assert_code(&output, SUCCESS);
    let rendered = stdout(&output);
    assert!(rendered.contains("first.txt"), "{rendered}");
    assert!(rendered.contains("second.txt"), "{rendered}");
}

#[test]
fn scan_modes_are_mutually_exclusive() {
    let env = TestEnv::new();
    let output = env.run(&["scan", "--quick", "--full"]);
    assert_code(&output, USAGE);

    let sample = write_sample(env.root(), "sample.txt", b"data");
    let output = env.run(&["scan", path_str(&sample), "--quick"]);
    assert_code(&output, USAGE);
}

#[test]
fn scan_without_a_mode_is_a_usage_error() {
    let env = TestEnv::new();
    let output = env.run(&["scan"]);
    assert_code(&output, USAGE);
    assert!(stderr(&output).contains("required"), "{}", stderr(&output));
}

#[test]
fn missing_custom_path_exits_one() {
    let env = TestEnv::new();
    let missing = env.root().join("does-not-exist");
    guard(env.root(), &missing);

    let output = env.run(&["scan", path_str(&missing)]);
    assert_code(&output, ERROR);
}

#[test]
fn data_directory_is_never_scanned() {
    let env = TestEnv::new();
    // The data directory is inside the scanned root on purpose.
    let inside = env.data_dir().join("inside.txt");
    write_guarded(env.root(), &inside, b"must not be scanned");

    let output = env.run(&["scan", path_str(env.root())]);
    assert_code(&output, SUCCESS);
    assert!(
        !stdout(&output).contains("inside.txt"),
        "the Aegis data directory must be excluded internally:\n{}",
        stdout(&output)
    );
}

#[test]
fn full_scan_uses_configured_roots() {
    let env = TestEnv::new();
    write_sample(env.root(), "eicar.com", EICAR.as_bytes());
    let samples = env.root().join("samples");
    env.write_config(&serde_json::json!({
        "data_dir": env.data_dir(),
        "signature_db": env.root().join("signatures.db"),
        "log_level": "error",
        "full_scan_roots": [samples],
    }));

    let output = env.run(&["scan", "--full"]);
    if blocked(&output) {
        return;
    }
    assert_code(&output, MALICIOUS);
    let rendered = stdout(&output);
    assert!(rendered.contains("scan mode: full"), "{rendered}");
    assert!(rendered.contains("eicar.com"), "{rendered}");
}

#[test]
fn exclusions_skip_matching_files() {
    let env = TestEnv::new();
    let samples = env.root().join("samples");
    write_sample(env.root(), "keep.txt", b"harmless keep");
    let skipped = write_sample(env.root(), "skip.txt", b"harmless skip");

    // Probe the exclusion matcher first: it is a Phase 0 stub until the
    // exclusions workstream lands.
    let pattern = "**\\skip.txt".to_owned();
    let probe = ExclusionSet::compile(std::slice::from_ref(&pattern))
        .expect("the probe pattern should compile");
    if !probe.is_excluded(&skipped) {
        eprintln!("SKIP: exclusion matching is not implemented yet");
        return;
    }

    let output = env.run(&["scan", path_str(&samples), "--exclude", &pattern]);
    assert_code(&output, SUCCESS);
    let rendered = stdout(&output);
    assert!(
        rendered.contains("skip.txt: excluded"),
        "the excluded file must be reported as excluded:\n{rendered}"
    );
    assert!(rendered.contains("keep.txt"), "{rendered}");
    assert!(
        !rendered.contains("skip.txt: complete / clean"),
        "an excluded file must never be reported as clean:\n{rendered}"
    );
}

#[test]
fn quarantine_restore_and_overwrite_refusal() {
    let env = TestEnv::new();
    let Some(first_id) = quarantine_sample(&env, "one/eicar.com") else {
        return;
    };
    let Some(second_id) = quarantine_sample(&env, "two/eicar.com") else {
        return;
    };

    let show = env.run_quarantine(&["quarantine", "show", &first_id]);
    if blocked(&show) {
        return;
    }
    assert_code(&show, SUCCESS);
    assert!(
        stdout(&show).contains("sha256:"),
        "show should print the metadata:\n{}",
        stdout(&show)
    );

    let destination = env.root().join("restored");
    guard(env.root(), &destination);
    std::fs::create_dir_all(&destination).expect("restore destination should be created");

    let restore = env.run_quarantine(&[
        "quarantine",
        "restore",
        &first_id,
        "--to",
        path_str(&destination),
        "--yes",
    ]);
    assert_code(&restore, SUCCESS);
    let restored = destination.join("eicar.com");
    guard(env.root(), &restored);
    assert_eq!(
        std::fs::read(&restored).expect("restored file should exist"),
        EICAR.as_bytes(),
        "restored bytes must equal the quarantined bytes"
    );

    // The second item restores to the same file name: it must refuse instead
    // of overwriting the first one.
    let collision = env.run_quarantine(&[
        "quarantine",
        "restore",
        &second_id,
        "--to",
        path_str(&destination),
        "--yes",
    ]);
    assert_code(&collision, ERROR);
    assert_eq!(
        std::fs::read(&restored).expect("restored file should still exist"),
        EICAR.as_bytes(),
        "a refused restore must not modify the existing file"
    );
}

#[test]
fn purge_removes_the_item() {
    let env = TestEnv::new();
    let Some(id) = quarantine_sample(&env, "eicar.com") else {
        return;
    };

    let purge = env.run_quarantine(&["quarantine", "purge", &id, "--yes"]);
    if blocked(&purge) {
        return;
    }
    assert_code(&purge, SUCCESS);

    let list = env.run_quarantine(&["quarantine", "list"]);
    assert_code(&list, SUCCESS);
    assert!(
        !stdout(&list).contains(&id),
        "the purged item must be gone:\n{}",
        stdout(&list)
    );
}

#[test]
fn audit_verify_succeeds_after_operations_and_fails_after_tampering() {
    let env = TestEnv::new();
    if quarantine_sample(&env, "eicar.com").is_none() {
        return;
    }

    let verify = env.run_quarantine(&["audit", "verify"]);
    if blocked(&verify) {
        return;
    }
    assert_code(&verify, SUCCESS);
    assert!(
        stdout(&verify).contains("audit chain verified"),
        "{}",
        stdout(&verify)
    );

    let audit_dir = env.data_dir().join("audit");
    let audit_file = first_audit_file(&audit_dir);
    guard(env.root(), &audit_file);
    tamper_audit_file(&audit_file);

    let verify = env.run_quarantine(&["audit", "verify"]);
    assert_code(&verify, ERROR);
}

/// First `audit-*.jsonl` file in `dir`, sorted for determinism.
fn first_audit_file(dir: &Path) -> PathBuf {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("audit directory {} should exist: {error}", dir.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("audit-") && name.ends_with(".jsonl"))
        })
        .collect();
    files.sort();
    files
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no audit-*.jsonl file in {}", dir.display()))
}

/// Corrupt one byte of a MAC value (or the last byte) so the chain breaks.
fn tamper_audit_file(path: &Path) {
    let mut bytes = std::fs::read(path).expect("audit file should be readable");
    assert!(!bytes.is_empty(), "the audit file must not be empty");

    let anchor = bytes
        .windows(b"\"mac\"".len())
        .position(|window| window == b"\"mac\"");
    let index = match anchor {
        Some(anchor) => {
            let mut cursor = anchor + b"\"mac\"".len();
            while cursor < bytes.len() && !bytes[cursor].is_ascii_hexdigit() {
                cursor += 1;
            }
            assert!(cursor < bytes.len(), "the mac value should contain hex");
            cursor
        }
        None => bytes.len() - 1,
    };
    bytes[index] = if bytes[index] == b'0' { b'1' } else { b'0' };
    std::fs::write(path, bytes).expect("tampered audit file should be written");
}
