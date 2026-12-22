# Parsers of untrusted files

Covers the detection engine ↔ untrusted file boundary (TB4, A5, A1). The M1 parsers are implemented: JSON configuration, PE metadata extraction, YARA rule compilation/matching, the signature manifest and the SQLite signature rows. M0 had no file parsing beyond JSON configuration.

Statuses below describe the M1 code. The M1 CI run has not happened yet, so "Implemented" means the control exists in the tree and is covered by tests and fuzz targets, not that it has passed the pipeline.

## Design assumptions

- Every scanned file is hostile, including files that look like documents, archives, or "just data".
- Rust prevents many memory-safety bugs, but not panics, unbounded allocation, stack exhaustion, infinite loops, logic errors, or `unsafe` in dependencies.
- Parsing is not the same as executing: a file can be harmless to parse and malicious to run, or vice versa. Detection must handle both.
- The scanner runs on user machines with limited time and memory; it must never let one file stall the whole scan.

## Threats

| ID | Threat | Impact | Mitigation | Status |
|---|---|---|---|---|
| PAR-1 | **Memory corruption in the PE/metadata parser.** Out-of-bounds reads, unchecked offsets, overlapping structures, malformed section tables. | Crash, information disclosure, potential code execution. | Safe Rust, bounds-checked reads, `checked_add`/`checked_mul` for every offset and size, validate ranges against the file length, no transmute, fuzz with a PE corpus. | Implemented (M1): safe Rust via `object`, checked arithmetic, bounded extraction, `pe_parse` fuzz target and property tests. |
| PAR-2 | **Memory corruption in YARA matching or rule compilation.** A crafted sample or rule hits a bug in the YARA engine or its Rust bindings. | Crash or code execution. | Use a maintained, reviewed YARA implementation/bindings; fuzz both rule compilation and matching; limit rule complexity; isolate matching in a worker process where practical. | Implemented (M1) for the YARA-X wrapper with limits; `yara_compile`/`yara_scan` targets exist. Worker isolation deferred. |
| PAR-3 | **Memory corruption in archive/container parsers** (ZIP, CAB, MSI, PDF, OLE, etc.). | Crash or code execution. | Prefer maintained crates, fuzz each parser, cap entry sizes/counts, never trust declared sizes, stream instead of loading whole archives. | Planned (M1+): no archive/container parser in M1. |
| PAR-4 | **Integer overflow / unbounded allocation.** Header-declared sizes (`SizeOfImage`, section sizes, entry counts, string lengths) drive `Vec::with_capacity` or arithmetic. | OOM, panic, wrong parse. | Cap allocations by the actual input size and an absolute maximum; use `checked_*`; avoid `with_capacity(untrusted)`; handle allocation failure gracefully. | Implemented (M1) for the PE and signature parsers: fixed caps, input-clamped slices, length checks before allocating row fields. |
| PAR-5 | **Stack exhaustion / deep recursion.** Nested archives, resource trees, YARA rule structure or recursive directory walking. | Stack overflow → process abort. | Depth limits, iterative algorithms, explicit work queues, thread with a known stack budget. | Implemented (M1): iterative resource walk and directory walk with depth caps. |
| PAR-6 | **Algorithmic complexity / time bombs.** Pathological input causes quadratic behavior, catastrophic regex backtracking in YARA rules, or an infinite loop. | Scan hangs; protection stalls. | Per-file and per-rule time budgets, cancellation, complexity limits on rules, progress/watchdog in workers, fuzz for hangs (timeout as failure). | Partially implemented (M1): file-size caps, bounded entropy sampling, YARA timeout and match caps, fuzz timeouts. No per-file watchdog yet. |
| PAR-7 | **Zip bomb / decompression bomb.** A small archive expands to gigabytes, or nested archives multiply. | Disk/memory exhaustion, denial of service. | Maximum expansion ratio, total decompressed bytes, nesting depth, entry count; scan compressed data too; abort and report rather than continue. | Planned (M1+): no decompression in M1. |
| PAR-8 | **Malformed PE input.** Truncated headers, `e_lfanew` beyond EOF, zero/overlapping sections, absurd import/resource directories, invalid machine types. | Parser panic or misleading metadata that evades detection. | Treat every field as suspect; structured error types; never panic; compare multiple views (header vs. mapped sections); fuzz with mutated real PEs. | Implemented (M1): structured `PeError`, bounded caps, fuzzing and property tests; malformed input is an error, never a panic. |
| PAR-9 | **Malicious YARA rules.** If community or update-supplied rules are treated as trusted code, a rule can be slow, wrong, or exploit the compiler. | DoS, false positives, potentially code execution in the compiler. | Curate and review rules, validate and compile in a sandboxed/limited context, cap rule size and complexity, sign updates (see [updates.md](updates.md)), test against a clean corpus. | Partially implemented (M1): rules are curated local files compiled with limits. Signing and update supply are deferred to M5. |
| PAR-10 | **Parser differential / evasion.** The scanner's view of the file differs from what Windows actually loads (headers, overlays, section alignment, packed data). | False negative: clean verdict on a malicious file. | Multiple independent detection layers (hash, static heuristics, YARA, emulation later), do not rely on a single parse, compare on-disk and mapped views, treat unparseable files as suspicious rather than clean. | Partially implemented (M1): hash, PE heuristics and YARA layers; unparseable files are never reported clean. Emulation is later. |
| PAR-11 | **TOCTOU between scan and execution.** The file is scanned, then modified/replaced before it runs. | Clean verdict on a file that is later malicious. | Open with restrictive sharing, scan the same handle, keep the handle until the decision is made; real-time blocking requires kernel callbacks (M4); cache keyed by file ID + hash, not path. | Partially implemented (M1/M4): the scanner reads one open handle, but without restrictive sharing. Blocking needs M4. |
| PAR-12 | **Fuzzing gaps.** No harness, no corpus, or fuzzing only runs manually, so regressions go unnoticed. | Latent crashes/exploits discovered by attackers first. | `cargo-fuzz` targets for every parser (config, PE, archives, YARA), seeded corpus, continuous/CI fuzzing with a time budget, regression tests for every found crash. | Partially implemented (M1): five fuzz targets and a bounded CI smoke job; no seed corpus is committed yet. |
| PAR-13 | **Missing size limits.** Multi-gigabyte files, sparse files or special files are read into memory or scanned forever. | OOM, hang, disk I/O thrash. | Maximum scan size with a documented policy, chunked/streaming reads, skip or specially handle sparse/device files, timeouts, resource budgets (see `aegis-resource`). | Implemented (M1): `max_file_size`, `max_analysis_size` and `memory_budget` with a documented skip/partial policy and streaming hashing. |
| PAR-14 | **Content leakage through logs or error messages.** Parser errors dump file content, paths or memory into logs. | Privacy loss, log injection. | Log metadata only (offset, error kind), never raw content; escape untrusted strings. | Implemented (M1): reports carry path, size and error text, never file content. |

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
| PE entropy is computed over a bounded sample (1 MiB per section, 16 MiB per file), so the reported value can differ from the full-slice entropy. | Accepted and documented; heuristics are advisory only |
| No seed corpus is committed, so fuzzing evidence is limited to the bounded CI smoke runs. | Accepted for M1; add a corpus with real fixtures |
