# Contributing to Aegis AV

Thanks for your interest. Aegis AV is an early-stage (M1) project, so the architecture and APIs are still changing. Opening an issue to discuss a larger change before writing code is usually the fastest path.

## Prerequisites

- Windows 10 or 11, x64 (the only supported development and runtime platform today).
- Rust stable. The workspace declares MSRV 1.95 in `Cargo.toml`; newer stable toolchains work.
- A linker: either the MSVC Build Tools (Visual Studio Build Tools with the C++ workload) or a GNU toolchain such as the `x86_64-pc-windows-gnu` target.
- Git.
- Nightly Rust and `cargo-fuzz` only if you want to fuzz (see [Fuzzing](#fuzzing)).

No toolchain is pinned in the repository, so the stable toolchain you have installed is used. CI installs stable explicitly.

## Local setup

```powershell
git clone https://github.com/duo8097/Aegis-AV.git
cd Aegis-AV
cargo build --workspace --locked
cargo test --workspace --locked
```

Run the CLI:

```powershell
cargo run -p aegis-cli -- version
cargo run -p aegis-cli -- config check
```

Build a signature database and its sidecar manifest from a text file of SHA-256
hashes (development tool; one hash per line, `#` comments and blank lines are
ignored, duplicates are skipped):

```powershell
cargo run -p aegis-signatures --bin aegis-sigbuild -- hashes.txt signatures.db signatures.db.manifest
```

Test data uses only EICAR (generated at runtime) and harmless fixtures - never
real malware. Some filesystem tests are `#[ignore]`d on Windows because the
environment can deny symlink/junction/ACL setup; run them with
`cargo test --workspace -- --ignored` (CI does).

## Checks CI runs

Every pull request must pass the same checks that run in CI:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
```

Run them locally before pushing. Formatting fixes can be applied automatically with `cargo fmt --all`.

CI also has an MSRV job that builds the workspace with Rust 1.95 (`cargo build --workspace --all-targets --locked`). Keep the declared MSRV honest: do not raise it without updating `Cargo.toml`, the CI job and `docs/development/decisions.md` together.

## Code style

- **Formatting:** rustfmt with default settings (`cargo fmt`). Do not hand-format around it.
- **No `unwrap`/`expect` in production code.** Handle errors explicitly; `unwrap` is acceptable only in tests where a panic is the intended failure mode.
- **No panics on untrusted input.** Parsers and IPC handlers must return errors, not panic. Use checked arithmetic for offsets and lengths.
- **Document `unsafe`.** The workspace denies `unsafe_code` by default. If a crate genuinely needs it, add a local, documented `allow` and a `// SAFETY:` comment explaining the invariants.
- **Errors:** use the typed enums in `aegis-common` (`AegisError`, `ConfigError`) with `thiserror`; avoid stringly-typed errors in library code.
- **Public items** should have doc comments (public items are documented in `aegis-common`).
- Keep changes consistent with the structure, naming, and patterns of the surrounding code.

## Parsing untrusted input

Every scanned file, YARA rule, signature record and configuration file is attacker-controlled:

- Never `unwrap`, `expect` or panic on input-derived data; return a typed error instead.
- Use checked arithmetic (`checked_add`, `checked_mul`) for every offset, length and count, and validate each against the remaining buffer before use.
- Cap allocations and recursion depth; never `Vec::with_capacity(untrusted_length)`.
- Treat an unparseable input as "not clean", never as benign.
- Add or extend a fuzz target for every new parser, and a regression test for every crash found.

## Fuzzing

Fuzz targets live in the separate `fuzz/` crate (not a workspace member) and use `cargo-fuzz` with libFuzzer, which require **nightly** Rust:

```powershell
rustup toolchain install nightly
cargo install cargo-fuzz --locked

cd fuzz
cargo fuzz list                                              # config_parse, pe_parse, manifest_parse, yara_compile, yara_scan
cargo fuzz run pe_parse                                      # runs until you stop it
cargo fuzz run pe_parse -- -runs=2000 -max_total_time=60     # bounded smoke run
```

- `fuzz/corpus/<target>/` holds the seed corpus and inputs libFuzzer finds interesting; `fuzz/artifacts/<target>/` receives crashing inputs. Both are gitignored by `fuzz/.gitignore`, so never commit them. Only small, harmless seeds belong in the corpus.
- Reproduce a crash by passing the artifact file: `cargo fuzz run <target> path/to/crash-...`.
- Minimize with `cargo fuzz tmin <target> path/to/crash-...`, then add a regression test to the owning crate before fixing the bug.
- CI runs only a bounded smoke test (a few thousand runs and a short time limit per target) in the `fuzz-smoke` job; that is not long-running fuzzing. Run longer locally when you touch a parser.
- Never put live malware in the corpus; use EICAR generated at runtime or inert crafted fixtures.

See [docs/development/fuzzing.md](docs/development/fuzzing.md) for the target list and corpus handling.

## Where code lives

| Path | Contents |
|---|---|
| `apps/aegis-cli/` | The `aegis` command-line binary. |
| `apps/aegis-service/` | Windows background service (placeholder until M3). |
| `crates/aegis-common/` | Shared errors, configuration, logging. |
| `crates/aegis-*/` | One crate per component from PLAN.md; most are stubs until their milestone. |
| `platform/windows/` | Windows API integration code. |
| `rules/` | YARA rules and native signatures. |
| `tests/` | Test assets for unit, integration, detection, performance and compatibility testing. |
| `docs/` | Architecture, security, development and threat-model documentation. |

Prefer putting logic in a library crate and keeping binaries thin.

## Commits and pull requests

- Make small, focused commits with imperative messages (for example `cli: reject unknown config fields`).
- One logical change per pull request; include tests and doc updates for behavior changes.
- Reference the relevant issue or milestone in the description.
- Explain *why* in the commit body when the change is not obvious.
- Do not commit build output (`target/`), local data directories, secrets, or live malware samples. Use EICAR or inert test fixtures instead.
- Run the checks above before pushing, and keep pull requests rebased on the current default branch.

## Security disclosure

Please **do not open a public issue for a suspected vulnerability**. Contact the maintainers privately first (for example through GitHub's private vulnerability reporting, if it is enabled for this repository) and give them a chance to investigate and respond before any public disclosure. Include the affected version or commit, reproduction steps, and the impact you believe is possible. No response timeline is promised at this stage of the project.

General questions, documentation fixes, and non-security bugs are welcome as normal public issues.
