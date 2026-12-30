# Aegis AV Threat Model

## Purpose and scope

This document describes the assets, trust boundaries, attacker profiles and threats for Aegis AV, and records which mitigations are planned. It is a living design document: it covers the whole planned product, but most controls are **planned** or **partial**, because only on-demand detection (M1) is complete and M2 (scanner and quarantine) is in progress.

**What M1 covers:**

- A Rust workspace with the M1 detection crates implemented (`aegis-common`, `aegis-database`, `aegis-signatures`, `aegis-heuristics`, `aegis-detection`, `aegis-scanner`) and later-milestone crates as stubs.
- `aegis-common`: strict configuration (logging, data directory, scan limits, memory budget, YARA and signature paths), error types, detection vocabulary and logging.
- Bounded SHA-256 hashing, a manifest-verified SQLite signature database, bounded PE metadata extraction and heuristics, YARA-X scanning and detection aggregation.
- A scanner with a deterministic walker (reparse-point policy) and a CLI (`aegis version`, `aegis config check`, `aegis scan <path>` with exit codes 0/1/2/3/4/5).
- Workspace lint policy that denies `unsafe_code`.

**What M2 adds (in progress):** quick/full/custom scan targets, exclusions, the identity-based scan cache, encrypted quarantine with restore and purge, and the HMAC-chained audit log. These are designed and their interfaces and shared types exist in the tree; the implementations are landing in parallel, so their controls are marked `Partial (M2)` until code and tests are complete. The Windows service and named-pipe IPC remain M3.

**What does not exist yet:** the Windows service, named-pipe IPC, the update manager, real-time protection, kernel driver, dashboard and installer. Threats against those components are analyzed as design intent and are marked `Planned (Mx)`.

## How to read the threat tables

| Status | Meaning |
|---|---|
| **Implemented (Mx)** | The control exists in the repository today. |
| **Partial (Mx)** | Some of the control exists, but it is incomplete. |
| **Planned (Mx)** | Designed for the named milestone; not present yet. |
| **Deferred** | Acknowledged but not scheduled. |
| **Accepted** | Residual risk knowingly accepted for now. |

Each ID is stable (`IPC-3`, `Q-5`, `UPD-2`, `PAR-7`, `CFG-4`) and can be referenced from issues, tests and pull requests.

## Assets

| ID | Asset | Why it matters | Where it lives (planned) |
|---|---|---|---|
| A1 | Signature/rule database | If an attacker can add, remove or alter signatures and YARA rules, detection can be disabled or turned against benign files. | `rules/`, local database under `data_dir` |
| A2 | Quarantine store | Holds live malware and the only copy of user files that were removed. It must be unreadable/unmodifiable to normal users and must not lose data. | `data_dir`/quarantine |
| A3 | Configuration | Controls log destinations, data paths and later detection/update policy. A tampered config can redirect writes or weaken protection. | `aegis.json` |
| A4 | Audit logs | Evidence of detections, quarantine, restore, updates and administrative actions. Tampering hides attacker activity. | `data_dir`/logs |
| A5 | User files | The data Aegis is supposed to protect; also the input to every parser. | User file system |
| A6 | Update channel | The path by which new signatures, rules and code reach the machine. Compromise means full control of detection content. | HTTPS source, staging directory |
| A7 | Service privileges | The background service runs with high privilege (SYSTEM or a dedicated service account). Its token is a direct path to full compromise. | Windows service |
| A8 | IPC endpoints | The named pipes between unprivileged CLI/UI and the privileged service. They turn a user-level request into a privileged action. | Named pipes |
| A9 | Backups | Copies of user data used for recovery. If malware is backed up, restoring can re-infect; if backups are encrypted by ransomware, recovery fails. | Local/external/USB/optional network storage |
| A10 | Detection verdicts and scan cache | Wrong verdicts cause false negatives, false positives or cache poisoning that skips files later. | SQLite under `data_dir` |

## Trust boundaries

| ID | Boundary | Data crossing | Primary concern |
|---|---|---|---|
| TB1 | Unprivileged CLI/UI ↔ privileged service | Commands, paths, scan results, quarantine/restore requests, status | Authentication and authorization of the client; message integrity and replay; impersonation in both directions |
| TB2 | Service ↔ network/update source | Manifests, signature databases, rules, update payloads | Authenticity, freshness (anti-rollback), confidentiality is secondary, availability |
| TB3 | Service ↔ future kernel driver | File/process events, verdicts, block decisions | A malicious or compromised driver defeats everything; driver input must not be trusted blindly either |
| TB4 | Detection engine ↔ untrusted files | Arbitrary bytes, PE metadata, archives, YARA input | Memory safety, resource exhaustion, parser differentials |
| TB5 | Quarantine ↔ file system | Captured files, restored files, metadata, ACLs | Path traversal, TOCTOU, integrity, permissions |
| TB6 | Low-integrity inputs | Command-line arguments, environment, config files, file names, paths, IPC fields | Every field from these sources is attacker-controlled until validated |
| TB7 | Installer/updater ↔ installed binaries and data | Executables, DLLs, config, database | Replacement, downgrade, privilege escalation during install/update |

## Attacker profiles

| ID | Profile | Typical capability | Primary goals |
|---|---|---|---|
| AP1 | Local unprivileged process | A standard user or another logged-in session can create files, named pipes, processes and environment variables; cannot write to protected directories. | Impersonate the service/client, get privileged actions performed, read quarantine, crash the service, poison config or logs. |
| AP2 | Malware running as the user | Code execution in the user's context, persistence, can manipulate anything the user owns, can phish for elevation. | Disable/evade detection, exfiltrate quarantined samples, trick the user into restoring malware, modify user-writable config, hide in logs. |
| AP3 | Admin/SYSTEM malware | Full local control, can stop services, load drivers, patch memory, modify protected files. | Disable Aegis entirely, tamper with signatures, read quarantine, forge audit logs. |
| AP4 | Remote/network attacker on the update path | Controls or intercepts network traffic, a proxy, DNS or a mirror. | Deliver malicious or stale signature/rule content, cause denial of service, downgrade detection. |
| AP5 | Supply-chain attacker | Can influence a dependency, build pipeline, signing key, release artifact or upstream signature source. | Ship code or content that Aegis trusts; persist across updates. |
| AP6 | Malicious file input | Crafts a file that the scanner parses: malformed PE, archive bomb, adversarial YARA input. | Crash or exploit the scanner, exhaust memory/disk, evade detection, achieve code execution. |
| AP7 | Physical access attacker | Can boot other media, attach devices, edit offline files, or use an admin session. | Modify binaries/config/database offline, steal quarantine or backups, bypass protection. |

Honest limits: Aegis cannot fully defend against AP3 or AP7 with user-mode components alone, and no antivirus can guarantee detection. Self-protection and a kernel driver raise the cost; they do not make compromise impossible.

## Threat areas

| Area | Document | IDs | Highest-risk themes |
|---|---|---|---|
| Service foundation: privileges, config, logs, audit | [foundation.md](foundation.md) | CFG-1…CFG-16 | Service loading user-writable config; log path abuse; exclusion abuse; audit tampering; cache poisoning; quarantine ACLs |
| IPC between CLI/UI and service | [ipc.md](ipc.md) | IPC-1…IPC-12 | Named-pipe squatting and impersonation; unauthorized privileged actions; replay |
| Quarantine and restore | [quarantine.md](quarantine.md) | Q-1…Q-18 | Path traversal; TOCTOU; restoring malware; store ACLs and integrity; protected paths; key compromise; purge data loss |
| Updates and update channel | [updates.md](updates.md) | UPD-1…UPD-13 | Signature verification; rollback/downgrade; atomic apply; metadata tampering |
| Parsers of untrusted files | [parsers.md](parsers.md) | PAR-1…PAR-16 | Memory corruption; zip bombs; malformed PE/YARA; quarantine metadata and audit records; fuzzing and size limits |

## Cross-cutting assumptions

- The Windows kernel, the file system and the OS security model are trusted. A compromised kernel defeats Aegis (see TB3 and AP3).
- Dependencies (Rust crates, YARA implementation, SQLite) are trusted only after review; supply-chain controls are planned, not proven.
- The user has legitimate control of their machine. Protection is best-effort against a user with administrator rights who deliberately disables it.
- No network service is exposed by Aegis itself. Network exposure exists only when the updater or optional intelligence features connect out.
- Physical access is outside the protection guarantee.

## Residual risks (current)

| Risk | Why it remains | Status |
|---|---|---|
| M0 detects nothing | Superseded by M1: on-demand detection exists, but there is no real-time monitor, service or remediation. | Partially resolved in M1 |
| Admin/SYSTEM malware can disable Aegis | No kernel driver or tamper protection yet; even later, an admin can usually win. | Accepted, hardening in M4/M5 |
| Config and data paths are user-controlled in development | Only the current-directory `aegis.json` default is cwd-relative; `data_dir` defaults to an absolute path (`%PROGRAMDATA%\Aegis` on Windows) but is not yet ACL-protected. Convenient for development, unsafe for a privileged service. | Planned (M3/M5) |
| Signature/update trust model is not defined | No signing keys or verification code exist yet. | Planned (M5) |
| Supply chain is not audited | No `cargo audit`/`cargo vet` gate, no signed releases yet. | Planned (M5/M7) |
| No fuzzing harness yet | Superseded by M1: fuzz targets exist for config, PE, YARA and manifest parsing; they run as a bounded smoke job in CI. M2 adds targets whose bodies are still landing. | Partially resolved in M1 |
| Quarantine, audit and scan-cache implementations are still landing | M2 work is happening in parallel: interfaces, shared types and stubs exist, and unfinished stubs fail closed with `NotImplemented` rather than pretending to work. | Partial (M2) |

## Out of scope

- Kernel-mode rootkits and bootkits, firmware/UEFI implants, and hardware attacks.
- Physical access, theft, and full-disk-encryption policy (the user's responsibility).
- Recovery of encrypted or deleted files without a clean backup (Aegis does not promise this).
- Network firewall, IDS/IPS and general endpoint hardening beyond what PLAN.md defines.
- Cloud account security; Aegis is local-first and requires no account.
- Non-Windows platforms (Linux support is a future possibility, not a commitment).
- Vulnerabilities in third-party software or in Windows itself, except where Aegis exposes or amplifies them.

## Changing this document

Update the relevant file when a threat is added, a mitigation lands, or a status changes. `Planned` → `Implemented` requires code and (where practical) a test that demonstrates the control. Keep IDs stable; add new IDs instead of renumbering.
