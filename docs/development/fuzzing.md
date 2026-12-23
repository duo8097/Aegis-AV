# Fuzzing

Aegis parses attacker-controlled data (scanned files, YARA rules, signature
manifests, JSON configuration, exclusion patterns, registry command lines,
quarantine metadata and audit records). Fuzzing is how we check that those
parsers never panic, hang or allocate without bound. See
[`docs/threat-model/parsers.md`](../threat-model/parsers.md) for the threats
this addresses.

## Setup

The fuzz targets live in the separate `fuzz/` crate at the repository root. It
is deliberately **not** a workspace member: `cargo-fuzz` builds it with
libFuzzer and sanitizers, which need a different toolchain and flags than the
normal workspace build.

Fuzzing uses `cargo-fuzz` with libFuzzer, which require **nightly** Rust:

```powershell
rustup toolchain install nightly
cargo install cargo-fuzz --locked
```

The workspace itself stays on stable; nightly is only for the `fuzz/` crate.

## Targets

| Target | Input | What it exercises | Must never |
|---|---|---|---|
| `config_parse` | Arbitrary bytes | JSON parsing into `aegis_common::Config` | panic; accept unknown fields silently |
| `pe_parse` | Arbitrary bytes | `aegis_heuristics::pe::parse` PE extraction | panic; allocate from untrusted sizes; loop forever |
| `yara_compile` | Arbitrary bytes | Compiling rule text with YARA-X | panic |
| `yara_scan` | Arbitrary bytes | Scanning bytes with a fixed rule set | panic; hang |
| `manifest_parse` | Arbitrary bytes | `aegis_signatures::DatabaseManifest::parse` (sidecar manifest text) | panic; allocate without bound |
| `exclusion_pattern` | Arbitrary bytes as a UTF-8-lossy string | `aegis_common::exclusions::validate_pattern` (exclusion globs) | panic; accept an empty or all-matching pattern |
| `registry_path` | Arbitrary bytes as a command line | `aegis_scanner::parse_registry_command` (`Run`/`RunOnce` and service `ImagePath` strings) | panic; return a path it did not strictly parse |
| `quarantine_metadata` | Arbitrary bytes | `aegis_quarantine::store::ObjectHeader::parse` (object header) and `parse_detection_metadata` (stored metadata JSON) | panic; allocate from untrusted sizes; accept a malformed header or metadata |
| `audit_record` | Arbitrary bytes | `aegis_common::audit::parse_record` (record structure only; the HMAC chain is not verified here) | panic; accept a structurally invalid record |
| `restore_path` | First line: stored original path; rest: `--to` destination | `aegis_quarantine::restore::resolve_destination` (lexical destination resolution only) | panic; resolve a path outside the chosen destination or accept a relative, `..` or device-namespace path |

List them with `cargo fuzz list` (from `fuzz/`). Every new parser should get a
target, or extend an existing one.

Each target covers exactly what its row says. `audit_record` parses one record
line but does not verify the HMAC chain: that needs the key and the preceding
record, and is covered by the audit unit tests. `quarantine_metadata` parses the
object header and the stored detection-metadata JSON, not the SQLite rows.
`restore_path` exercises `resolve_destination` only; the canonicalization,
reparse-point and protected-path checks happen later in `prepare_destination`
and are covered by unit tests, not by this target.

SQLite row parsing is **not** fuzzed: SQLite itself is fuzzed upstream, and our
row mapping in `aegis-signatures` is unit-tested against tampered databases
(oversized text/blob values, out-of-range severity/confidence). The
`manifest_parse` target covers the text manifest that is verified before the
database is opened.

## Running

From the `fuzz/` directory:

```powershell
cd fuzz
cargo fuzz build                         # build every target
cargo fuzz run pe_parse                   # run until interrupted (Ctrl+C)
cargo fuzz run pe_parse -- -runs=2000 -max_total_time=60   # bounded run
cargo fuzz run pe_parse path/to/crash-...                  # replay one input
```

Useful libFuzzer flags: `-runs=N`, `-max_total_time=SECONDS`, `-timeout=SECONDS`
(a per-input hang limit), `-rss_limit_mb=MB` (memory limit) and `-max_len=BYTES`.
A timeout is a failure, not a slow success.

On Windows, local fuzzing depends on the nightly toolchain and a working
libFuzzer build; CI runs it on Linux, which is the supported smoke path.

## What CI runs

The `fuzz-smoke` job in `.github/workflows/ci.yml` runs on `ubuntu-latest` with
nightly Rust:

1. install `cargo-fuzz`,
2. `cargo fuzz build` for all targets,
3. run each target bounded:
   `cargo fuzz run <target> -- -runs=2000 -max_total_time=60 -timeout=25 -rss_limit_mb=2048`.

The job has a 30-minute ceiling. This is a **smoke test**, not sustained
fuzzing: it catches an immediate crash or hang in a target, but it will not find
deep bugs. Run longer locally (minutes to hours) when you touch a parser.
Full fuzzing stays local or scheduled.

## Corpus and artifacts

- `fuzz/corpus/<target>/` is the seed corpus plus inputs libFuzzer finds
  interesting.
- `fuzz/artifacts/<target>/` receives inputs that crashed or timed out.
- Both are ignored by `fuzz/.gitignore` (along with `fuzz/target/`,
  `fuzz/coverage/` and the fuzz `Cargo.lock`). Do not commit them.
- Seed only small, harmless inputs: minimal/truncated PE files, valid and
  invalid JSON, short rule snippets. Never add live malware; EICAR, if used,
  must be generated at runtime from string fragments.
- A crashing input is handled like a bug report: replay it
  (`cargo fuzz run <target> <artifact>`), minimize it
  (`cargo fuzz tmin <target> <artifact>`), add it as a regression test in the
  owning crate, then fix the bug.

## Writing a target

- `#![no_main]` plus `libfuzzer_sys::fuzz_target!(|data: &[u8]| { ... })`.
- Call only the parser under test; do not do filesystem or network I/O.
- The body must be deterministic and must not leak unbounded work: the fuzzer
  supplies arbitrary lengths, so the parser (not the target) enforces caps.
- Assert on invariants where you can (for example, a successful parse
  re-serializes to a valid value), but never `unwrap` on fuzz input.
