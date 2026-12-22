# Updates and the update channel

Covers the service ↔ update source boundary (TB2, A6, A1) and the apply path on disk (TB7). The update manager is planned for M5; nothing exists in M0.

**Current M1 integrity limit:** the signature database is checked against a sidecar SHA-256 manifest before loading, but that protects against **corruption, not tampering**. Anyone who can write the database can also rewrite the manifest and its hash. Authenticity (a signed manifest with a pinned key) arrives with the M5 update work (UPD-1/UPD-2).

## Design assumptions

- Update content is authoritative: a malicious signature database can disable detection or flag arbitrary clean files, and updated rules are effectively code-like input to the detector.
- TLS protects the transport, but the trust anchor must be a signature verified locally with a key pinned in the Aegis binary. A compromised mirror or CA must not be enough.
- The machine may be offline, behind a broken proxy, or unable to reach the update source. Failure to update must not break the last working database.
- The updater runs with high privilege, so every path and archive entry it handles is security-sensitive.

## Threats

| ID | Threat | Impact | Mitigation | Status |
|---|---|---|---|---|
| UPD-1 | **Unverified update content.** The updater accepts a database or rules without checking a cryptographic signature (trusting TLS or a file hash only). | Remote attacker delivers malicious signatures; detection disabled or weaponized. | Detached signature (e.g., Ed25519) over a canonical manifest that includes version, hashes and payload metadata; verify before parsing or installing; fail closed. | Planned (M5) |
| UPD-2 | **Signature verification bypass.** The code verifies a different byte range than the one used, verifies after parsing, accepts a missing/empty signature, or the file changes between verify and use. | Same as UPD-1 despite "verification exists". | Verify the exact bytes that are installed (hash the staged file, verify manifest signature, re-hash after install); reject empty/malformed signatures; negative tests with tampered fixtures; no parse-before-verify. | Planned (M5) |
| UPD-3 | **Signing key compromise or poor key custody.** The update signing key is stored on a build machine, in the repo, or in an online service. | Full compromise of the update channel for every user. | Offline/HSM-backed signing key, documented rotation, separation from TLS keys, revocation plan; never ship a private key; public key pinned in the binary. | Planned (M5) |
| UPD-4 | **Rollback / downgrade.** A valid old, signed database with weaker detection is replayed, or the attacker forces a downgrade to a version with a known bypass. | Detection gap; re-enable known-bad behavior. | Monotonic version/sequence number, minimum supported version, anti-rollback counter in protected storage, expiry timestamps; reject anything older than the installed version unless an explicit admin action with audit. | Planned (M5) |
| UPD-5 | **Man-in-the-middle.** Interception of HTTP(S) traffic, malicious proxy, DNS spoofing, or an update URL that is plaintext HTTP. | Tampered content, stale content, denial of service. | HTTPS with certificate validation, plus signature verification as the real trust anchor; no insecure HTTP; do not disable certificate checks for proxies; pin where sensible. | Planned (M5) |
| UPD-6 | **Metadata tampering.** The manifest's version, hashes, URL, expiry or detection counts are modified while the payload stays signed (or the manifest is not covered by the signature). | Downgrade, wrong payload, misleading UI, redirect to attacker URL. | Sign the entire canonical manifest; bind version and hashes to the payload; reject unsigned fields; ignore manifest-provided URLs for the trust decision; validate counts and sizes. | Planned (M5) |
| UPD-7 | **Non-atomic apply.** The database is overwritten in place; the process crashes or is killed mid-write. | Corrupt or partially updated database; scanner fails or silently uses bad data. | Download and verify in a staging directory on the same volume; write with fsync; swap atomically (rename or directory switch); verify the installed copy; keep the previous version until the new one is proven loadable. | Planned (M5) |
| UPD-8 | **No rollback after a bad update.** A signed but broken or maliciously over-broad database is applied and cannot be reverted. | Outage or mass false positives with no recovery. | Keep N−1 (or more) verified versions; automatic rollback on load/self-test failure; explicit admin rollback with audit; never delete the last known-good copy. | Planned (M5) |
| UPD-9 | **Path traversal in the update payload.** Archive entries such as `..\..\Windows\System32\x.dll`, absolute paths, symlinks or ADS escape the staging directory. | Arbitrary write as SYSTEM during update. | Extract with safe entry-name validation (no `..`, no absolute paths, no reparse points), into a fresh staging directory, with the service's own naming; never trust archive paths. | Planned (M5) |
| UPD-10 | **Resource exhaustion.** A huge update or decompression bomb fills the disk or memory during download/extraction. | Denial of service; failed protection. | Size caps from the signed manifest, decompression ratio and total-byte limits, entry count limits, streaming hash/verify, free-space checks, timeouts. | Planned (M5) |
| UPD-11 | **Privileged path abuse.** The updater writes as SYSTEM to a directory an unprivileged user can influence (staging, cache, temp), allowing file replacement. | Privilege escalation. | Protected staging/data directories with restrictive ACLs; no temp paths from the environment; validate every path component; no reparse points. | Planned (M5) |
| UPD-12 | **Update freeze / staleness.** The attacker simply blocks updates (network, hosts file, service stop) so the machine runs an old database indefinitely. | Detection degrades silently. | Expiry on signature databases, staleness warnings in UI and logs, health status, alert after N days; do not fail open to "always clean" when stale. | Planned (M5/M7) |
| UPD-13 | **Upstream signature-source compromise.** A trusted threat-intelligence feed (ClamAV, YARA community rules, MalwareBazaar, ThreatFox) supplies bad or malicious rules, or a dependency of the parser is compromised. | False positives, detection bypass, or code execution via rules (supply chain). | Curated and reviewed rules, validation and sandboxed compilation, provenance tracking, rate-limited rollout, rollback, pinned and audited dependencies. | Planned (M1/M5) |

## Notes

- **Trust the signature, not the server.** TLS is transport hygiene. The local verification with a pinned key is what protects users if a mirror, CDN or CA is compromised.
- **Bind metadata to content.** A signed payload with unsigned "version 999" is a downgrade/rollback hole.
- **Atomicity is a security property.** A half-written database is both an availability problem and a chance to load unexpected content.
- **Expiry fights freeze attacks** but must not brick an offline machine; warn and degrade visibly instead.
- **The old version stays until the new one proves itself.** Rollback is part of applying an update, not an afterthought.

## Residual risks

| Risk | Status |
|---|---|
| A compromised signing key defeats all update controls. | Accepted; mitigated by offline key custody and rotation |
| An offline machine cannot receive new signatures. | Accepted; staleness is surfaced |
| The upstream signature sources are outside Aegis's control. | Accepted; mitigated by curation and rollback |
| Update code does not exist in M0. | Accepted for M0 |
