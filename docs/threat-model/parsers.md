# Parsers of untrusted files

Covers the detection engine ↔ untrusted file boundary (TB4, A5, A1). Parsers are planned for M1; M0 has no file parsing beyond JSON configuration. The only M0 control is the workspace lint policy that denies `unsafe_code`.

## Design assumptions

- Every scanned file is hostile, including files that look like documents, archives, or "just data".
- Rust prevents many memory-safety bugs, but not panics, unbounded allocation, stack exhaustion, infinite loops, logic errors, or `unsafe` in dependencies.
- Parsing is not the same as executing: a file can be harmless to parse and malicious to run, or vice versa. Detection must handle both.
- The scanner runs on user machines with limited time and memory; it must never let one file stall the whole scan.

## Threats

| ID | Threat | Impact | Mitigation | Status |
|---|---|---|---|---|
| PAR-1 | **Memory corruption in the PE/metadata parser.** Out-of-bounds reads, unchecked offsets, overlapping structures, malformed section tables. | Crash, information disclosure, potential code execution. | Safe Rust, bounds-checked reads, `checked_add`/`checked_mul` for every offset and size, validate ranges against the file length, no transmute, fuzz with a PE corpus. | Planned (M1) |
| PAR-2 | **Memory corruption in YARA matching or rule compilation.** A crafted sample or rule hits a bug in the YARA engine or its Rust bindings. | Crash or code execution. | Use a maintained, reviewed YARA implementation/bindings; fuzz both rule compilation and matching; limit rule complexity; isolate matching in a worker process where practical. | Planned (M1) |
| PAR-3 | **Memory corruption in archive/container parsers** (ZIP, CAB, MSI, PDF, OLE, etc.). | Crash or code execution. | Prefer maintained crates, fuzz each parser, cap entry sizes/counts, never trust declared sizes, stream instead of loading whole archives. | Planned (M1+) |
| PAR-4 | **Integer overflow / unbounded allocation.** Header-declared sizes (`SizeOfImage`, section sizes, entry counts, string lengths) drive `Vec::with_capacity` or arithmetic. | OOM, panic, wrong parse. | Cap allocations by the actual input size and an absolute maximum; use `checked_*`; avoid `with_capacity(untrusted)`; handle allocation failure gracefully. | Planned (M1) |
| PAR-5 | **Stack exhaustion / deep recursion.** Nested archives, resource trees, YARA rule structure or recursive directory walking. | Stack overflow → process abort. | Depth limits, iterative algorithms, explicit work queues, thread with a known stack budget. | Planned (M1) |
| PAR-6 | **Algorithmic complexity / time bombs.** Pathological input causes quadratic behavior, catastrophic regex backtracking in YARA rules, or an infinite loop. | Scan hangs; protection stalls. | Per-file and per-rule time budgets, cancellation, complexity limits on rules, progress/watchdog in workers, fuzz for hangs (timeout as failure). | Planned (M1) |
| PAR-7 | **Zip bomb / decompression bomb.** A small archive expands to gigabytes, or nested archives multiply. | Disk/memory exhaustion, denial of service. | Maximum expansion ratio, total decompressed bytes, nesting depth, entry count; scan compressed data too; abort and report rather than continue. | Planned (M1) |
| PAR-8 | **Malformed PE input.** Truncated headers, `e_lfanew` beyond EOF, zero/overlapping sections, absurd import/resource directories, invalid machine types. | Parser panic or misleading metadata that evades detection. | Treat every field as suspect; structured error types; never panic; compare multiple views (header vs. mapped sections); fuzz with mutated real PEs. | Planned (M1) |
| PAR-9 | **Malicious YARA rules.** If community or update-supplied rules are treated as trusted code, a rule can be slow, wrong, or exploit the compiler. | DoS, false positives, potentially code execution in the compiler. | Curate and review rules, validate and compile in a sandboxed/limited context, cap rule size and complexity, sign updates (see [updates.md](updates.md)), test against a clean corpus. | Planned (M1/M5) |
| PAR-10 | **Parser differential / evasion.** The scanner's view of the file differs from what Windows actually loads (headers, overlays, section alignment, packed data). | False negative: clean verdict on a malicious file. | Multiple independent detection layers (hash, static heuristics, YARA, emulation later), do not rely on a single parse, compare on-disk and mapped views, treat unparseable files as suspicious rather than clean. | Planned (M1) |
| PAR-11 | **TOCTOU between scan and execution.** The file is scanned, then modified/replaced before it runs. | Clean verdict on a file that is later malicious. | Open with restrictive sharing, scan the same handle, keep the handle until the decision is made; real-time blocking requires kernel callbacks (M4); cache keyed by file ID + hash, not path. | Planned (M1/M4) |
| PAR-12 | **Fuzzing gaps.** No harness, no corpus, or fuzzing only runs manually, so regressions go unnoticed. | Latent crashes/exploits discovered by attackers first. | `cargo-fuzz` targets for every parser (config, PE, archives, YARA), seeded corpus, continuous/CI fuzzing with a time budget, regression tests for every found crash. | Planned (M1+) |
| PAR-13 | **Missing size limits.** Multi-gigabyte files, sparse files or special files are read into memory or scanned forever. | OOM, hang, disk I/O thrash. | Maximum scan size with a documented policy, chunked/streaming reads, skip or specially handle sparse/device files, timeouts, resource budgets (see `aegis-resource`). | Planned (M1) |
| PAR-14 | **Content leakage through logs or error messages.** Parser errors dump file content, paths or memory into logs. | Privacy loss, log injection. | Log metadata only (offset, error kind), never raw content; escape untrusted strings. | Planned (M1) |

## Notes

- **Rust is not a free pass.** `unsafe` in dependencies, panics, and resource exhaustion are still real. The workspace denies `unsafe_code` in Aegis's own crates (M0), but dependencies must be reviewed and fuzzed.
- **Fail suspicious, not clean.** A file the parser cannot understand should not automatically be considered benign; it should be reported or handled by another layer.
- **Bound every resource:** bytes read, bytes allocated, decompressed size, recursion depth, rule count, time. These limits belong to the parser API, not to individual call sites.
- **Fuzz what ships.** A harness that is not run is documentation, not a control.
- **Scan handles, not paths.** This removes a whole class of swap attacks (PAR-11).
- **No live malware in the repository.** Use EICAR and inert crafted fixtures.

## Residual limits

| Risk | Status |
|---|---|
| A bug in a third-party parser crate can still compromise the scanner. | Accepted with review/fuzzing; consider worker isolation (M1/M2) |
| Perfect detection is impossible; packed or novel malware may evade static parsing. | Accepted; multiple layers and future emulation/behavioral detection |
| Parsers do not exist in M0, so no fuzzing evidence exists yet. | Accepted for M0 |
