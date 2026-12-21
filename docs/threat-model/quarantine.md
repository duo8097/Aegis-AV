# Quarantine and restore

Covers the quarantine store (A2), the quarantine ↔ file-system boundary (TB5), and restore back to the user file system (A5). Quarantine is planned for M2; nothing exists in M0.

## Design assumptions

- Quarantine holds hostile content. Every byte in it must be treated as malicious input, even when it is "just a text file" that was flagged.
- Quarantine also holds the only remaining copy of some user files. Losing it is data loss.
- The service, not the user process, owns the store and performs all operations on it.
- Restoring a file is a privileged, security-relevant action and must never be automatic.

## Threats

| ID | Threat | Impact | Mitigation | Status |
|---|---|---|---|---|
| Q-1 | **Path traversal through entry naming.** A detected file named `..\..\Windows\System32\x.dll`, containing an alternate data stream (`file.txt:evil.exe`), or using a device name is used to build the quarantine path. | Attacker-controlled write outside the store; overwrite of protected files. | Store entries under opaque random/content-derived IDs, never the original name; keep the original path only as metadata in SQLite; reject `..`, absolute paths, ADS and reserved names when displaying/using names. | Planned (M2) |
| Q-2 | **Path traversal or overwrite on restore.** The recorded original path is manipulated, or the target now resolves somewhere sensitive (e.g., over a service binary or another user's profile). | Privilege escalation, destruction of system files. | Restore only to a validated, canonicalized path; refuse protected/system locations; refuse to overwrite an existing file (`CREATE_NEW`); compare the recorded volume/file ID where possible; require explicit user confirmation showing the full target. | Planned (M2) |
| Q-3 | **TOCTOU during capture.** The file is swapped, replaced by a junction/symlink, hard-linked, or modified between detection, hashing and moving into quarantine. | Quarantines the wrong file, misses the malware, or moves an attacker-chosen target. | Open the source once with a handle, record volume serial + file ID, hash from the handle, quarantine from the handle, re-verify identity before deletion; do not follow reparse points; handle sharing modes that prevent concurrent writes. | Planned (M2) |
| Q-4 | **TOCTOU during restore.** After the target path is checked, an attacker replaces a component with a junction/symlink or creates the file first. | Write outside the intended location, overwrite attack, re-infection of a chosen path. | Operate on handles, open parent directories with no-follow and validate each component, use `CREATE_NEW`, re-check the final path, refuse reparse points. | Planned (M2) |
| Q-5 | **Restoring executable content.** A user is tricked (or malware triggers the UI) into restoring malware, which is then executed, or Aegis restores it into an auto-run location. | Re-infection, code execution. | Explicit confirmation with the detection name and target; re-scan before restore; restore to a neutral location by default; never execute or open the file; mark it with Mark-of-the-Web and a conservative ACL; never restore into startup/auto-run paths. | Planned (M2/M6) |
| Q-6 | **Integrity failure.** A quarantine entry or its metadata is modified, truncated or swapped, so the restored file is not the one that was captured. | Restoring attacker-chosen content; false evidence. | Record SHA-256 (and size) at capture; verify on every access/restore; AEAD encryption detects modification; fail closed and audit on mismatch; do not silently restore. | Planned (M2) |
| Q-7 | **Weak ACLs/permissions.** A normal user can read (steal samples), write, rename or delete quarantine entries. | Sample theft, tampering, evidence destruction, DoS. | Store under a protected directory with a DACL granting access only to SYSTEM/Administrators/the service account; deny normal users; all user-facing access goes through the service with authorization; integrity level high. | Planned (M2) |
| Q-8 | **Encryption and key management.** Entries are stored in plaintext (samples can be extracted) or encrypted with a key that the user/malware can read; losing the key loses the user's files. | Sample theft, or permanent data loss. | Encrypt with an AEAD; keep the key in DPAPI (machine scope) or a service-account-protected store, never in `aegis.json`; document that key loss means quarantine loss and provide an explicit export/recovery path before deletion. | Planned (M2) |
| Q-9 | **Metadata tampering.** The quarantine database (original path, hash, verdict, timestamp) is edited to change what is restored or shown. | Restore of a different file or path; misleading history. | Protect the database with the same ACLs; store integrity-protected records (hash chain or MAC); cross-check metadata against the entry's content hash before restore. | Planned (M2) |
| Q-10 | **Resource exhaustion.** Many large files, or repeated quarantine of the same file, fill the disk. | Denial of service; protection and logging fail. | Per-entry and total size limits, quotas, deduplication by hash, retention policy, free-space checks, alerting; the service keeps working (or fails safely) when the store is full. | Planned (M2) |
| Q-11 | **Quarantine versus backup confusion.** Quarantined malware is included in a backup and restored later; or quarantine is treated as a backup and auto-purged. | Re-infection, or user data loss. | Document that quarantine is not a backup; exclude quarantine from normal backups or encrypt and label it clearly; retention with user visibility; never silently delete the only copy. | Planned (M2/M6) |
| Q-12 | **Malicious content processed during quarantine operations.** A quarantined file is parsed, previewed, thumbnailed or re-scanned in an unsafe way. | Parser memory-safety or DoS issues (see [parsers.md](parsers.md)). | Do not parse on capture/restore beyond what is needed; hash only; any preview or re-scan uses the hardened parser limits; no shell/thumbnail handlers. | Planned (M1/M2) |
| Q-13 | **Audit gaps.** Quarantine, restore, export and delete actions are not logged, or the log can be forged. | Abuse is invisible; no attribution. | Audit every operation (file hash, original path, caller, result) to a protected log; append-only; correlate with IPC caller identity (IPC-11). | Planned (M2) |

## Notes

- **Quarantine is a security boundary and a data-preservation feature at the same time.** The design must fail closed for security (verify, never execute) but fail safe for data (never silently discard the only copy).
- **Never trust the original filename.** It is attacker-controlled and may be the whole attack.
- **Handle-based operations** (open once, act on the handle) are the main defense against the TOCTOU class; path-based check-then-act is not acceptable for privileged quarantine operations.
- **Restore is the reverse direction of the same boundary** and deserves at least as much scrutiny as capture.

## Residual risks

| Risk | Status |
|---|---|
| A file quarantined by mistake may be hard for a non-technical user to restore. | Accepted; mitigate with clear UI and documentation (M2/M7) |
| The user can be tricked into confirming a restore. | Accepted; re-scan and default-safe target reduce impact |
| Encryption key loss destroys quarantined data. | Accepted with documented recovery path |
| An administrator can read or delete the store. | Accepted; cannot be prevented from an admin context |
