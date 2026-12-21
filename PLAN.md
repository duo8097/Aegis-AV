# Aegis AV — Project Development Plan

> **Lightweight. Protective. Recoverable.**

## 1. Project Overview

Aegis AV is an open-source Windows antivirus and endpoint protection solution focused on lightweight operation, reliable malware detection, system protection, and post-infection recovery.

### Core objectives

1. Lightweight resource consumption.
2. Multi-layer malware detection.
3. Real-time system protection.
4. Recovery and remediation after malware infections.
5. Privacy-first, local-first architecture.
6. Open-source development and transparent security practices.

### Target platform

- Windows 11 x64 (primary).
- Supported Windows 10 versions (secondary).
- Future possibility: Linux support.

## 2. Core Principles

### Lightweight
- Low idle CPU and memory consumption.
- Incremental scanning and caching.
- Event-driven monitoring.
- Adaptive resource management.
- Avoid unnecessary disk I/O.
- Background tasks must not interfere with user workloads.

### Security
- Multi-layer detection.
- Secure database updates.
- Least-privilege architecture.
- Protected quarantine.
- Safe handling of untrusted files.
- No automatic destructive actions based solely on heuristic results.

### Recovery
- Malware detection and containment.
- System integrity verification.
- Windows security configuration repair.
- Persistence auditing.
- File recovery when a verified backup is available.
- Recovery verification and audit logs.

### Privacy
- Local-first operation.
- No mandatory cloud service.
- No mandatory account.
- No automatic file uploads.
- Optional cloud intelligence.

## 3. Technology Stack

| Component | Technology |
|---|---|
| Core engine | Rust |
| GUI | C# + WinUI 3 |
| Windows integration | Windows APIs |
| Kernel driver | C / C++ (future) |
| Database | SQLite |
| Configuration | JSON |
| IPC | Authenticated Named Pipes |
| Detection rules | YARA |
| Native signatures | Custom format |
| CI/CD | GitHub Actions |
| Build system | Cargo + MSBuild |

## 4. System Architecture

### Main components

**Aegis Service**
- Main background service.
- Coordinates detection and protection.
- Manages security policies.
- Controls remediation operations.

**Detection Engine**
- Signature detection.
- SHA-256 matching.
- YARA integration.
- Static heuristics.
- Detection aggregation.

**Scanner**
- Quick scan.
- Full scan.
- Custom directory scan.
- Incremental scanning.
- Exclusion management.

**Real-time Monitor**
- File-system event monitoring.
- Process monitoring.
- Event-based scanning.
- Future kernel minifilter integration.

**Quarantine Manager**
- Isolate suspicious or malicious files.
- Integrity verification.
- Restore functionality.
- Audit history.

**Update Manager**
- Download threat intelligence.
- Validate signatures.
- Verify database integrity.
- Atomic updates and rollback.

**Recovery Engine**
- System integrity checking.
- Windows security settings repair.
- Persistence auditing.
- File recovery integration.
- Recovery verification.

**Resource Manager**
- CPU and memory budgets.
- Worker pool management.
- Scan scheduling.
- Cache management.
- Adaptive background workload.

**Aegis Dashboard**
- Protection status.
- Scan controls.
- Threat history.
- Quarantine management.
- Recovery Center.
- Settings and diagnostics.

## 5. Threat Intelligence Sources

### Initial sources

1. ClamAV signature database.
   - Main database.
   - Daily database.
   - Bytecode database.
   - Use a compatible detection engine or adapter.

2. YARA Rules.
   - Malware pattern detection.
   - Community rules.
   - Curated and validated rules.

3. MalwareBazaar.
   - Malware hash intelligence.
   - Malware family information.
   - Optional API integration.

4. ThreatFox.
   - Indicators of compromise.
   - IP, domain, URL and hash intelligence.
   - Expiration and reputation management.

### Native Aegis Database

Develop an independent signature database containing:

- SHA-256 hashes.
- File signatures.
- Detection metadata.
- Severity.
- Confidence.
- Source provenance.
- First-seen and last-verified timestamps.

### Database requirements

- Versioning.
- Digital signatures.
- Incremental updates.
- Integrity validation.
- Rollback.
- Deduplication.
- License and provenance tracking.

## 6. Recovery System

Recovery is a core product feature, not merely an additional utility.

### Recovery modules

**File Recovery**
- Recover files from verified backups.
- File integrity verification.
- Recovery preview.
- User-confirmed restoration.

**System Repair**
- Windows security configuration checks.
- Firewall configuration verification.
- Defender status verification.
- Registry integrity checks.
- System configuration repair.

**Persistence Audit**
- Startup applications.
- Scheduled Tasks.
- Windows Services.
- Run/RunOnce entries.
- Other suspicious auto-start mechanisms.

**Backup Integration**
- Optional feature.
- Local backup support.
- External HDD/SSD support.
- USB storage support.
- Optional network storage.
- No mandatory cloud storage.

### Important limitation

Aegis must not promise recovery of encrypted or deleted personal files without an available clean backup or a valid recovery method.

## 7. Lightweight Performance Strategy

- Event-driven monitoring.
- Hash-based scan caching.
- Incremental scanning.
- Bounded worker pools.
- Adaptive CPU scheduling.
- Memory limits.
- Efficient SQLite usage.
- Lazy initialization.
- Background I/O throttling.

### Initial performance targets

These are development goals, not measured guarantees.

| Metric | Target |
|---|---|
| Idle RAM | 50–100 MB |
| Idle CPU | Near 0% |
| GUI startup | Under 2 seconds |
| Idle background CPU | Average below 2% |
| Cache | Avoid redundant file analysis |

Security and system stability take priority over performance targets.

## 8. Repository Structure

```text
aegis-av/
├── apps/
│   ├── aegis-cli/
│   ├── aegis-service/
│   └── aegis-dashboard/
│
├── crates/
│   ├── aegis-core/
│   ├── aegis-scanner/
│   ├── aegis-detection/
│   ├── aegis-signatures/
│   ├── aegis-heuristics/
│   ├── aegis-quarantine/
│   ├── aegis-updater/
│   ├── aegis-recovery/
│   ├── aegis-backup/
│   ├── aegis-resource/
│   ├── aegis-database/
│   └── aegis-common/
│
├── platform/
│   └── windows/
│       ├── process/
│       ├── filesystem/
│       ├── etw/
│       ├── amsi/
│       └── driver/
│
├── rules/
│   ├── yara/
│   └── signatures/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── detection/
│   ├── performance/
│   └── compatibility/
│
├── docs/
│   ├── architecture/
│   ├── security/
│   ├── development/
│   └── threat-model/
│
├── installer/
├── Cargo.toml
├── LICENSE
├── README.md
└── CONTRIBUTING.md
```

## 9. Development Roadmap

### M0 — Foundation
Estimated: 2–3 weeks.

- Rust workspace.
- Module architecture.
- Logging.
- Configuration.
- CLI foundation.
- CI/CD.
- Threat model.

**Deliverable:** Initial project infrastructure.

### M1 — Detection Engine
Estimated: 3–5 weeks.

- SHA-256 hashing.
- Native signature database.
- YARA integration.
- PE metadata parsing.
- Detection aggregation.
- Detection reports.

**Deliverable:** Functional file detection engine.

### M2 — Scanner and Quarantine
Estimated: 3–4 weeks.

- Quick scan.
- Full scan.
- Custom scan.
- Exclusions.
- Quarantine.
- Restore.
- Audit logs.

**Deliverable:** Usable on-demand antivirus scanner.

### M3 — Background Protection
Estimated: 4–6 weeks.

- Windows Service.
- File event monitoring.
- Process monitoring.
- Scan scheduling.
- Background protection.
- Service recovery.

**Deliverable:** Background endpoint protection.

### M4 — Windows Integration
Estimated: 4–8 weeks.

- AMSI integration.
- ETW monitoring.
- Windows security integration.
- Minifilter research and prototype.
- Compatibility testing.

**Deliverable:** Advanced Windows integration.

### M5 — Intelligence and Hardening
Estimated: 4–6 weeks.

- Threat intelligence integration.
- Signed database updates.
- Rollback.
- Resource optimization.
- IPC security.
- Self-protection.

**Deliverable:** Reliable security infrastructure.

### M6 — Recovery
Estimated: 4–6 weeks.

- System integrity checker.
- Security configuration repair.
- Persistence audit.
- Backup integration.
- File recovery.
- Recovery verification.

**Deliverable:** Recovery Center.

### M7 — Public Beta
Estimated: 6–8 weeks.

- WinUI dashboard.
- Installer.
- Update system.
- Compatibility testing.
- Performance benchmarking.
- False-positive evaluation.
- Security audit.
- Public documentation.

**Deliverable:** Aegis AV Public Beta.

Estimated overall development time: approximately 30–46 weeks for one developer working part-time. Actual duration depends on testing depth and Windows integration complexity.

## 10. Testing Strategy

### Detection testing
- EICAR test files.
- Verified detection samples in isolated labs.
- Clean software corpus.
- False-positive evaluation.
- Rule regression testing.

### Performance testing
- CPU consumption.
- RAM consumption.
- Disk I/O.
- Scan throughput.
- Cache efficiency.

### Stability testing
- Long-running service tests.
- Database corruption tests.
- Interrupted updates.
- Recovery failure scenarios.
- Windows compatibility.

### Security testing
- IPC authorization.
- Quarantine integrity.
- Update signature validation.
- Privilege separation.
- Fuzz testing of file parsers.

## 11. Release Plan

| Version | Milestone |
|---|---|
| 0.1.0 | Foundation + Detection Engine |
| 0.2.0 | Scanner + Quarantine |
| 0.3.0 | Windows Service |
| 0.4.0 | Real-time Protection |
| 0.5.0 | Windows Integration |
| 0.6.0 | Recovery Engine |
| 0.7.0 | Intelligence + Hardening |
| 0.9.0 | Public Beta |
| 1.0.0 | Stable Release |

## 12. Project Philosophy

Aegis AV follows three principles:

**Lightweight**
Protect the system without becoming a burden.

**Protective**
Detect, prevent and contain security threats.

**Recoverable**
Help users restore system integrity and recover data after security incidents.

> Security first. Transparency always. Performance matters.

---

**Project status:** Planning / Pre-development

**Initial priority:** M0 — Foundation and M1 — Detection Engine.