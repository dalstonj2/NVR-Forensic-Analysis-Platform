# DVR/NVR Forensic Analysis Platform — 4-Member QA & Testing Workplan

> **Comprehensive Quality Assurance, Forensic Validation, and Judicial Admissibility Testing Plan for a 4-Member Engineering Team.**

---

## 1. Executive QA Objectives & Testing Strategy

As the platform transitions from development to testing, the primary objective is to validate **forensic reproducibility**, **zero byte alteration**, **high-throughput carving**, and **court admissibility** under statutory legal requirements (**Section 63 BSA 2023 / Section 65B IEA**).

### Core Testing Pillars:
1. **Evidence Integrity**: Guarantee that physical/logical evidence drives remain 100% unaltered.
2. **Proprietary Filesystem & Carving Correctness**: Verify extraction accuracy across Dahua, Hikvision, CP Plus, Uniview, and generic H.264/H.265 streams.
3. **Forensic Intelligence & AI Safety**: Validate deterministic rule-based anomaly detection and ensure zero LLM hallucinations in forensic reports.
4. **End-to-End System Security & Legal Compliance**: Test granular RBAC, database encryption at rest, Merkle-chained audit logging, and certified PDF/UCO exports.

---

## 2. 4-Member Team Role & Work Allocation Matrix

```
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│                           4-MEMBER FORENSIC TESTING SQUAD                               │
├──────────────────────────┬──────────────────────────┬───────────────────────────────────┤
│ Role / Member            │ Primary Focus Area       │ Key Modules & Services Tested     │
├──────────────────────────┼──────────────────────────┼───────────────────────────────────┤
│ MEMBER 1: Acquisition,   │ Physical Disk Imager,    │ • disk_acquisition.py             │
│ Integrity & Cryptography │ Kernel Write-Blocking,   │ • write_blocker.py                │
│ Lead                     │ Merkle Trees & Manifests │ • hashing.py, merkle.py           │
│                          │                          │ • app.cli.verify_evidence         │
├──────────────────────────┼──────────────────────────┼───────────────────────────────────┤
│ MEMBER 2: Parsers,       │ Proprietary Filesystems, │ • dahua_dhfs.py, hikvision_hikfs  │
│ Carving Engine & SDK     │ Multi-Core Parallel      │ • plugins/uniview, generic_carver │
│ Lead                     │ Carver, Reassembly & Audio│• plugins/sdk/* (parallel, triage) │
├──────────────────────────┼──────────────────────────┼───────────────────────────────────┤
│ MEMBER 3: Video Tamper,  │ Tamper & Gap Analysis,   │ • services/integrity/tamper.py    │
│ TrueTime & AI Anomaly    │ RTC Drift Corrector,     │ • services/integrity/time_sync.py │
│ Review Lead              │ Rule Engine & Ollama LLM │ • services/anomaly_reporting/*    │
├──────────────────────────┼──────────────────────────┼───────────────────────────────────┤
│ MEMBER 4: Security,      │ RBAC, DB Encryption,     │ • core/rbac.py, encryption.py     │
│ Judicial Export & UI/UX  │ Merkle Audit Ledger, BSA │ • services/integrity/reports.py   │
│ Lead                     │ PDF, CASE/UCO & Frontend │ • frontend/ (UI, Timeline, App)   │
└──────────────────────────┴──────────────────────────┴───────────────────────────────────┘
```

---

## 3. Detailed Work Breakdown by Member

---

### MEMBER 1: Hardware Acquisition, Write-Blocking & Evidence Integrity Lead

#### Focus Area:
Physical disk acquisition, kernel-level write-blocking, live memory dual-hashing, bad-sector fault tolerance, 4KB block Merkle trees, cryptographic manifests, and air-gapped verification CLI.

#### Test Execution Tasks & Test Cases:

1. **Kernel & Software Write-Blocking Validation**:
   - **Linux**: Verify that `blockdev --setro` and `hdparm -r1` are invoked correctly and prevent disk writes.
   - **macOS**: Test `diskutil unmountDisk` to ensure partitions are unmounted before character device (`/dev/rdiskX`) access, blocking Spotlight and `.fseventsd`.
   - **Negative Write Test**: Attempt to perform a raw write (`dd` or write stream) to an acquired device and confirm OS-level rejection.

2. **Bit-Stream Acquisition & Dual-Hashing Telemetry**:
   - Perform live imaging of synthetic and real raw disk images (`.raw`, `.dd`, `.img`).
   - Validate concurrent in-memory dual calculation of **MD5** and **SHA-256** without secondary passes.
   - Verify progress telemetry: throughput calculation (MB/s), estimated time remaining (ETA), and byte accuracy.

3. **Bad-Sector Recovery & Zero-Filling**:
   - Simulate a degraded disk with unreadable sectors.
   - Verify that the acquisition engine does not crash, replaces unreadable sectors with `0x00` zero-fill padding, and logs exact defect LBA offsets.

4. **4KB Merkle Tree & Manifest Integrity**:
   - Generate Merkle trees for raw disk images; verify inclusion proofs and root hashes.
   - Modify a single byte at a known offset in a disk copy and verify that `verify_manifest()` and `verify_evidence.py` pinpoint the exact 4 KB corrupted block.

5. **Air-Gapped Standalone CLI Testing**:
   - Test `python -m app.cli.verify_evidence <image_path> <manifest_path>` and `--sha256 <hash> --check-merkle` in a standalone offline terminal.

#### Test Suite Commands:
```bash
PYTHONPATH=backend pytest backend/tests/test_disk_acquisition.py -v
PYTHONPATH=backend pytest backend/tests/test_hashing.py -v
PYTHONPATH=backend pytest backend/tests/test_phase1_integrity.py -v
PYTHONPATH=backend pytest backend/tests/test_integrity_module.py -v
```

#### Deliverables:
- Acquisition & Write-Block Verification Test Report.
- Integrity & Merkle Tree Validation Checklist.

---

### MEMBER 2: CCTV Filesystem Parsers, Parallel Carving & Stream SDK Lead

#### Focus Area:
Deep proprietary CCTV filesystem parsing (Dahua, Hikvision, CP Plus, Uniview/Hanwha), generic NAL unit bitstream carving, multi-core parallel carver throughput, fragmented sector reassembly, Annex-B bitstream repair, audio demuxing, and on-scene quick triage.

#### Test Execution Tasks & Test Cases:

1. **Dahua & CP Plus (`DHFS` / `DHAV`) Parsing**:
   - Test superblock discovery and `DHAV` frame header detection (`0x44484156`).
   - Verify 32-bit packed timestamp decoding across month/day/hour/minute/second bitfields.
   - Verify recovery of deleted video chunks marked with `0xFEFEFEFE`.

2. **Hikvision (`HIKFS` / `IFS`) Parsing**:
   - Test `HIKF` superblock identification, sector allocation tables, and partition maps.
   - Verify extraction of active `HKVS` video packets (`0x484B5653`).
   - Test recovery of unallocated deleted frames marked with `0xFFFFFFFF`.

3. **Uniview & Hanwha Wisenet (`UNVFS` / `WST1`) Parsing**:
   - Validate `UNVF`, `UNVS`, and `WST1` magic byte matching and timestamp decoding.
   - Test extraction of multi-channel video streams and channel mapping.

4. **Multi-Core Parallel Carver (>350 MB/s)**:
   - Run parallel carving with sliding overlap windows (64 KB overlap) across 4 to 8 CPU cores.
   - Verify that chunks spanning process chunk boundaries are not truncated or dropped.
   - Benchmark throughput performance on multi-gigabyte files.

5. **Fragmented Sector Reassembly & Bitstream Repair**:
   - Test out-of-order PTS (Presentation Time Stamp) reassembly into continuous streams.
   - Validate Annex-B bitstream reconstruction for corrupted streams and verify synthesis of missing SPS (`0x67` / `0x27`) and PPS (`0x68` / `0x28`) NAL headers.
   - Verify G.711 / PCM audio demuxing from multiplexed video packets.

6. **On-Scene Quick Triage Engine**:
   - Test time-window filtering to ensure first responders can isolate footage from the last 24–48 hours in minutes.

#### Test Suite Commands:
```bash
PYTHONPATH=backend pytest backend/tests/test_parsers.py -v
PYTHONPATH=backend pytest backend/tests/test_phase2_parsers.py -v
PYTHONPATH=backend pytest backend/tests/test_carver.py -v
PYTHONPATH=backend pytest backend/tests/test_plugin_sdk.py -v
```

#### Deliverables:
- Parser Accuracy & Deleted Frame Recovery Benchmark Report.
- Multi-Core Parallel Carver Performance Telemetry Log.

---

### MEMBER 3: Video Tamper Detection, AI Anomaly Review & Ollama LLM Lead

#### Focus Area:
Video integrity analysis, timestamp gap detection, Group-of-Pictures (GOP) splice detection, TrueTime RTC clock drift calibration, rule-based forensic anomaly detection, grounded Ollama LLM report generation (`llama3.2`), and RAG knowledge base validation.

#### Test Execution Tasks & Test Cases:

1. **Video Tamper & GOP Splice Detection**:
   - Create synthetic test video streams with deliberate timestamp gaps (>30 seconds), backward time jumps (reversals), and missing I-frames.
   - Verify that `detect_tampering()` identifies each anomaly with accurate severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), confidence score, and byte offset.
   - Test double-compression artifact detection.

2. **TrueTime RTC Clock Drift Calibration**:
   - Test clock skew correction when a DVR's internal CMOS battery is dead or deliberately desynchronized.
   - Provide reference anchor timestamps and verify that all recording chunk start/end times are correctly calibrated.

3. **Rule-Based Forensic Anomaly Engine**:
   - Test structured case evaluation against the 11+ rule checks:
     - Hash mismatch detection
     - Unverified/missing manifests
     - Low parser confidence (<70%) or unknown vendor
     - Broken chain of custody or sequence gaps
     - Unallocated sector recovery failures
   - Verify that all findings are deterministic and explainable.

4. **Grounded Ollama LLM Integration & Anti-Hallucination Testing**:
   - Connect local Ollama (`llama3.2`) via `http://127.0.0.1:11434/api/generate`.
   - Verify that generated prompts are strictly grounded in structured case data.
   - Test adversarial cases (e.g. prompt injection, missing fields) to ensure the LLM never fabricates facts or makes unproven legal conclusions.
   - **Offline Fallback Test**: Stop the Ollama service and verify that the API gracefully delivers the deterministic forensic report without crashing.

5. **RAG Knowledge Base & Synthetic Benchmarks**:
   - Validate `rag_knowledge_base.jsonl` entries against forensic standard definitions.
   - Run benchmark evaluations against `synthetic_forensic_cases()`.

#### Test Suite Commands:
```bash
PYTHONPATH=backend pytest backend/tests/test_anomaly_reporting.py -v
PYTHONPATH=backend pytest backend/tests/test_anomaly_api.py -v
PYTHONPATH=backend pytest backend/tests/test_phase2_integrity.py -v
```

#### Deliverables:
- Video Tamper & GOP Anomaly Test Results.
- LLM Grounding, Safety & Anti-Hallucination Evaluation Report.

---

### MEMBER 4: Security, RBAC, Judicial Court Reporting & Frontend Web Lead

#### Focus Area:
Authentication & RBAC permission matrix, column-level database encryption at rest, Merkle hash-chained audit logging, Section 63 BSA 2023 / Section 65B certified PDF reports, CASE/UCO JSON-LD ontology exports, and end-to-end frontend web UI/UX workflows.

#### Test Execution Tasks & Test Cases:

1. **RBAC & Authorization Matrix Validation**:
   - Test all 5 user roles (`ADMIN`, `EXAMINER`, `REVIEWER`, `PARSER_WORKER`, `AUDITOR`) across all API endpoints.
   - Verify that unauthorized actions (e.g. `REVIEWER` attempting evidence deletion or `AUDITOR` attempting evidence ingestion) return `403 Forbidden`.
   - Test JWT token expiration, signature tampering, and header validation.

2. **Database Column-Level Encryption at Rest**:
   - Ingest sensitive case notes and evidence deregistration justifications.
   - Inspect the raw database file directly via SQLite/PostgreSQL CLI to verify that text fields are encrypted ciphertext and unreadable in plaintext.

3. **Merkle Hash-Chained Audit Ledger**:
   - Verify that every examiner action (ingest, verify, parse, carve, export, deregister) creates an immutable audit record.
   - Verify cryptographic chaining (`sequence_number`, `previous_log_hash`, `record_hash`, `row_hmac`).
   - Deliberately alter an audit log row in the database and verify that `GET /api/v1/cases/{id}/audit/verify-chain` detects the tamper location.

4. **Section 63 BSA 2023 / Section 65B Court-Ready PDF Certificate**:
   - Generate official PDF certificates using ReportLab.
   - Verify that all legal metadata is present: FIR Number, Seizure Panchnama No., Investigating Officer details, Court Name, Examiner Agency, SHA-256 and MD5 hashes.
   - Scan the embedded verification QR code with a mobile scanner to verify cryptographic payload integrity.

5. **CASE / UCO JSON-LD Standard Export**:
   - Export case data and validate JSON-LD graph syntax against the NIST CASE ontology validator.
   - Verify compatibility with digital forensics suites (EnCase, FTK, Autopsy).

6. **Frontend Web UI/UX End-to-End User Journeys**:
   - **Case Management Vault**: Test case creation, editing, and statutory metadata display.
   - **Physical Disk Imager**: Verify real-time telemetry updates and write-block indicators.
   - **Multi-Camera Timeline**: Test timeline scrubbing, camera grid view, active vs. deleted clips display, and CCTV canvas snapshot exports.
   - **AI Anomaly Review Panel**: Test sample selection, model execution, severity metric cards, and report download buttons.

#### Test Suite Commands:
```bash
PYTHONPATH=backend pytest backend/tests/test_api.py -v
PYTHONPATH=backend pytest backend/tests/test_judicial_metadata_and_export.py -v
PYTHONPATH=backend pytest backend/tests/test_phase1_evidence_lifecycle.py -v
```

#### Deliverables:
- RBAC & Database Security Audit Report.
- Judicial Admissibility & PDF Certificate Validation Report.
- Frontend Cross-Browser & UI/UX Test Log.

---

## 4. 5-Day Testing Sprint Schedule

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                5-DAY TESTING TIMELINE                                  │
├─────────────┬──────────────────────────────────────────────────────────────────────────┤
│ DAY 1       │ • Environment setup & test data generation on all 4 workstations.        │
│ Baseline &  │ • Run full baseline test suite: `PYTHONPATH=backend pytest backend/tests`│
│ Unit Tests  │ • Member 1: Write-blocker & imaging unit tests.                          │
│             │ • Member 2: Parser signature & superblock unit tests.                    │
│             │ • Member 3: Tamper detection & rule anomaly unit tests.                  │
│             │ • Member 4: RBAC & auth unit tests.                                      │
├─────────────┼──────────────────────────────────────────────────────────────────────────┤
│ DAY 2       │ • Member 1: Physical disk acquisition, dual-hashing & bad sector tests.  │
│ Deep Sub-   │ • Member 2: Parallel carver (>350 MB/s) & fragmented reassembly tests.   │
│ system QA   │ • Member 3: GOP splice analysis & TrueTime RTC drift calibration tests.  │
│             │ • Member 4: Column-level DB encryption & Merkle audit chain tests.       │
├─────────────┼──────────────────────────────────────────────────────────────────────────┤
│ DAY 3       │ • Member 1: 4KB Merkle tree tamper localization & offline CLI tests.     │
│ Integration │ • Member 2: Deleted frame carving (`0xFE`, `0xFF`) & bitstream repair.   │
│ & Boundary  │ • Member 3: Grounded Ollama LLM integration & offline fallback tests.    │
│             │ • Member 4: Section 63 BSA 2023 PDF & CASE/UCO export validation.        │
├─────────────┼──────────────────────────────────────────────────────────────────────────┤
│ DAY 4       │ • End-to-End System Testing across all 4 roles combined.                 │
│ End-to-End  │ • Ingestion -> Write-Block -> Parse -> Carve -> Tamper Check ->          │
│ Pipeline QA │   AI Anomaly Review -> Multi-Camera Timeline -> Court Report Export.     │
│             │ • Stress testing with multi-gigabyte disk dumps.                         │
├─────────────┼──────────────────────────────────────────────────────────────────────────┤
│ DAY 5       │ • Bug triage, regression testing & final validation.                     │
│ Bug Triage  │ • Run complete 111-test suite with 100% pass rate.                       │
│ & Sign-Off  │ • Compile consolidated QA Sign-Off Dossier for court deployment.         │
└─────────────┴──────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Bug Classification & Severity Matrix

When reporting defects in the issue tracker, all team members must use the following standard triage matrix:

| Severity Level | Description | Example Forensic Scenario | Resolution SLA |
| :--- | :--- | :--- | :--- |
| **P0 - Blocker** | System crashes, data corruption, byte alteration on source drive, or cryptographic hash failure. | Source disk hash changes after acquisition; write-blocker fails to engage; crash on corrupted sector. | Fix within 4 hours; blocks release. |
| **P1 - Critical** | Core forensic function failure; incorrect parsing; invalid legal certificate; security bypass. | Dahua/Hikvision parser fails to detect valid stream; RBAC permission escalation; PDF QR code invalid. | Fix within 24 hours. |
| **P2 - Major** | Performance degradation; partial carving failure; non-critical UI issue. | Parallel carver throughput drops below 150 MB/s; timeline synchronization off by 1 frame. | Fix within 48 hours. |
| **P3 - Minor** | Minor cosmetic styling issue; wording/typo in UI or documentation. | Badge pill color mismatch; toast message phrasing improvement. | Fix in next sprint cycle. |

---

## 6. QA Sign-Off Checklist & Acceptance Criteria

Before certifying the platform as **Production-Ready & Court-Admissible**, all 4 members must verify:

- [ ] **Zero Byte Alteration**: 100% verified that source disk hash is identical before and after acquisition/parsing.
- [ ] **111/111 Automated Tests Passing**: Zero failures across the pytest test suite.
- [ ] **Dual Hashing Accuracy**: Streaming MD5 and SHA-256 verified against reference utilities (`shasum -a 256`, `md5sum`).
- [ ] **Filesystem Extraction Accuracy**: Dahua (`DHFS`), Hikvision (`HIKFS`), Uniview (`UNVFS`), and Generic NAL carvers successfully extract active and deleted clips.
- [ ] **Tamper Detection Accuracy**: Timestamp gaps, backward jumps, and missing I-frames successfully flagged with byte offsets.
- [ ] **AI Safety & Grounding**: LLM report strictly bounded to structured facts; offline fallback working seamlessly.
- [ ] **Statutory Compliance**: Section 63 BSA 2023 / Section 65B IEA PDF certificates generated with valid HMAC and QR codes.
- [ ] **Security & Privacy**: RBAC matrix enforced across all endpoints; database columns encrypted at rest; Merkle audit ledger verified untampered.
- [ ] **Frontend Usability**: Multi-camera timeline scrubbing, canvas video player, and evidence management verified.
