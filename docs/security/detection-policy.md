# Detection policy

How a scan result becomes a verdict and an exit code in M1. This is the
user-facing summary of the decisions in
[`docs/architecture/m1-detection-design.md`](../architecture/m1-detection-design.md);
the design document is the source of truth.

Scope: local, on-demand detection (hash signatures, YARA rules, static
heuristics, PE metadata). M1 only detects and reports. It never deletes,
quarantines or blocks anything.

## Verdicts

Each file gets one verdict:

| Verdict | Meaning |
|---|---|
| `Clean` | Fully analyzed, nothing was found. |
| `Suspicious` | Findings that are not conclusive, or a potentially malicious finding below the confirmation threshold. |
| `Malicious` | A confirmed finding from a non-heuristic detector. |
| `Unknown` | Not fully analyzed, so no clean verdict can be given. |

## How the verdict is chosen

In order:

1. **Malicious:** at least one non-heuristic detection (hash signature or
   YARA) with severity `High` or `Critical` **and** confidence of at least 70.
2. **Suspicious:** otherwise, any detection with severity `Medium` or higher,
   including a hash/YARA detection that is serious but below the confidence
   threshold. Heuristic findings also land here.
3. **Unknown:** otherwise, if the file was not fully analyzed
   (`status != Complete`).
4. **Clean:** only when the file was fully analyzed and nothing was found.

Precedence is therefore `Malicious` > `Suspicious` > `Unknown` > `Clean`.
The `Unknown` step only applies when the result would otherwise be `Clean`.

### The heuristic cap

Heuristics are advisory. A heuristic detection can raise a file to
`Suspicious` at most: a heuristic-only result is **never** `Malicious`, no
matter its severity or confidence. This follows PLAN.md's rule that Aegis must
not take destructive action based solely on heuristic results. Confirming a
verdict requires a hash signature or a YARA rule.

## Complete, partial and skipped files

| Status | Meaning |
|---|---|
| `Complete` | Every applicable detector ran on the whole file. |
| `Partial` | At least one detector errored or was skipped for this file; the others ran. |
| `Skipped` | Nothing was analyzed: too large, unreadable, non-regular, or excluded by policy. |

The reason is always recorded in the report's `errors` (for example
`file exceeds max_file_size`, `yara: scan timed out`, `read: access denied`).

Key cases:

- A file larger than `max_file_size` is `Skipped`.
- A file between `max_analysis_size` and `max_file_size` is hashed and checked
  against hash signatures, but PE/YARA analysis is skipped: `Partial`.
- A failing or panicking detector makes the file `Partial`; it never aborts the
  other detectors.
- Symbolic links and junctions excluded by the walk policy
  (`follow_links = false`) are informational exclusions, not `Skipped`, so a
  repository containing a symlink does not fail a scan.

**A skipped or partial file is never reported as `Clean`.**

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed, no malicious detection (`Clean` or `Suspicious`). |
| `1` | Runtime error (configuration, I/O setup, logging). |
| `2` | Reserved for command-line usage errors (reported by clap). |
| `3` | Command recognized but not implemented. |
| `4` | Malicious detected. |
| `5` | Scan incomplete (skipped or partial files) and no malicious detection. |

Priority for a completed scan: **malicious (`4`) > incomplete (`5`) >
success (`0`)**.

Notes:

- `Suspicious` exits `0` by design: it is a warning, not a confirmed threat,
  and M1 takes no destructive action. Scripts that want to treat suspicious
  files specially should parse the report instead of the exit code.
- `1` means the scan could not run (for example an invalid configuration or an
  unusable log sink). `5` means the scan ran but could not fully analyze part
  of its input. Do not conflate them.
- `2` is owned by the argument parser; `3` is used for commands that exist but
  are not implemented, so it never collides with a usage error.
