# Multi-Vendor DVR/NVR Forensic Analysis Platform

> **A standardized, evidence-preserving forensic acquisition, deep proprietary filesystem parsing, AI anomaly detection, and judicial reporting platform for surveillance DVR/NVR systems.**

Compliant with **Section 63 Bharatiya Sakshya Adhiniyam (BSA) 2023**, **Section 65B Indian Evidence Act**, and **NIST CASE / UCO (Unified Cyber Ontology)**.

---

## Table of Contents
1. [Executive Summary & Problem Statement](#1-executive-summary--problem-statement)
2. [Full System Architecture (6-Tier Overview)](#2-full-system-architecture)
3. [Deep Subsystem Architecture](#3-deep-subsystem-architecture)
   - [Subsystem 1: Physical Acquisition & Kernel Write-Blocking](#subsystem-1-physical-acquisition--kernel-write-blocking)
   - [Subsystem 2: Proprietary CCTV File System Parsers & Vendor SDK](#subsystem-2-proprietary-cctv-file-system-parsers--vendor-sdk)
   - [Subsystem 3: Forensic Cryptography, Integrity & Admissibility](#subsystem-3-forensic-cryptography-integrity--admissibility)
   - [Subsystem 4: AI Anomaly Review & Grounded Local LLM Pipeline](#subsystem-4-ai-anomaly-review--grounded-local-llm-pipeline)
   - [Subsystem 5: Security, RBAC & Database Encryption](#subsystem-5-security-rbac--database-encryption)
   - [Subsystem 6: Frontend Desktop Web Client](#subsystem-6-frontend-desktop-web-client)
4. [Entity-Relationship & Data Model](#4-entity-relationship--data-model)
5. [Complete API Route Matrix](#5-complete-api-route-matrix)
6. [End-to-End Forensic Investigation Lifecycle](#6-end-to-end-forensic-investigation-lifecycle)
7. [Presentation Slide Deck Outline](#7-presentation-slide-deck-outline)
8. [Directory Structure & Source Code Layout](#8-directory-structure--source-code-layout)
9. [Quickstart & Testing Guide](#9-quickstart--testing-guide)

---

## 1. Executive Summary & Problem Statement

Surveillance DVR/NVR forensics presents critical challenges in criminal and civil litigation:
1. **Proprietary Filesystems**: Surveillance manufacturers (Dahua, Hikvision, CP Plus, Uniview, Hanwha Wisenet) do not use FAT32, NTFS, or Ext4. They format storage with proprietary structures (`DHFS`, `HIKFS`, `UNVFS`, `WST1`) with custom block allocations and bit-packed timestamps that standard operating systems cannot mount.
2. **Intentional Tampering & Anti-Forensics**: Perpetrators often delete footage, format drives, or disconnect DVR power. Recovering fragmented video and detecting excised intervals requires low-level bitstream parsing and Group-of-Pictures (GOP) continuity analysis.
3. **Strict Chain-of-Custody & Statutory Admissibility**: Digital evidence must withstand rigorous cross-examination. Hashing, block-level Merkle verification, immutable audit logging, and certified reporting under **Section 63 BSA 2023 / Section 65B IEA** are legally mandatory.

This platform provides an end-to-end, automated, and explainable pipeline from raw physical disk bitstream acquisition to court-ready forensic certification.

---

## 2. Full System Architecture

```mermaid
graph TB
    subgraph UI["1. Presentation & Forensic Interface Tier"]
        FE1["Case Management & Judicial Metadata"]
        FE2["Physical Disk Imager & Telemetry"]
        FE3["Multi-Camera Sync Timeline & Video Player"]
        FE4["AI-Assisted Forensic Anomaly Review"]
        FE5["Court-Ready PDF & CASE/UCO Exporter"]
    end

    subgraph API["2. API Gateway & Security Middleware Tier"]
        GW["FastAPI Core Application (app/main.py)"]
        AUTH["JWT Authentication & Granular RBAC (core/rbac.py)"]
        ENC["AES-CBC/HMAC Column-Level Encryption (core/encryption.py)"]
        SEC["Global Exception Handler & Anti-Leak Middleware"]
    end

    subgraph SVC["3. Service & Orchestration Tier"]
        CS["CaseService (services/case_service.py)"]
        ES["EvidenceService (services/evidence_service.py)"]
        DA["DiskAcquisitionService (services/disk_acquisition.py)"]
        WB["WriteBlockerService (services/write_blocker.py)"]
        XS["CaseUCOExportService (services/export_service.py)"]
    end

    subgraph ENG["4. Deep Forensic Parsing & Carving Engine (Plugins & SDK)"]
        REG["Dynamic Plugin Registry (@register_parser)"]
        DH["Dahua / CP Plus Plugin (DHFS/DHAV)"]
        HK["Hikvision Plugin (HIKFS/HKVS)"]
        UN["Uniview / Hanwha Plugin (UNVFS/WST1)"]
        CARV["Generic H.264 / H.265 NAL Carver"]
        SDK1["Multi-Core Parallel Carver (sdk/parallel_carver.py)"]
        SDK2["Fragmented Sector Reassembly (sdk/reassembly.py)"]
        SDK3["Bitstream Repair & Demuxer (sdk/bitstream_repair.py)"]
        SDK4["On-Scene Quick Triage (sdk/triage.py)"]
    end

    subgraph INT["5. Cryptographic Integrity & Tamper Detection Subsystem"]
        HASH["Dual Streaming Hash (SHA-256 + MD5)"]
        MERK["4KB Block-Level Merkle Tree Generator"]
        MANI["Cryptographic Evidence Manifest (JSON)"]
        TAMP["Video Tamper & GOP Splice Detector"]
        TIME["TrueTime RTC Clock Drift Corrector"]
        AUD["Merkle Hash-Chained Audit Trail"]
        CLI["Air-Gapped Standalone Verifier (cli/verify_evidence.py)"]
    end

    subgraph AI_LLM["6. AI Anomaly Review & Knowledge Base Tier"]
        AD["Rule-Based Forensic Anomaly Detector"]
        RF["Deterministic Forensic Report Generator"]
        OLL["Grounded Ollama LLM Prompting Pipeline"]
        RAG["Forensic RAG Knowledge Base (rag_knowledge_base.jsonl)"]
    end

    subgraph DB["7. Storage & Persistence Tier"]
        SQL[("Encrypted Database (SQLite / PostgreSQL)")]
        RAW[("Raw Physical Disk Images (.raw / .dd / .img)")]
        PROC[("Immutable Read-Only Processing Copies")]
        EXP[("CASE/UCO JSON-LD & BSA-2023 PDFs")]
    end

    UI --> GW
    GW --> AUTH --> SVC
    SVC --> ENG
    SVC --> INT
    SVC --> AI_LLM
    SVC --> DB
    ENG --> DB
    INT --> DB
    AI_LLM --> DB
```

---

## 3. Deep Subsystem Architecture

### Subsystem 1: Physical Acquisition & Kernel Write-Blocking
- **Files**: `backend/app/services/write_blocker.py`, `backend/app/services/disk_acquisition.py`, `backend/app/api/v1/acquisition.py`
- **Write-Blocker Safeguards**:
  - **Linux**: Sets kernel block-device read-only mode via `blockdev --setro <dev>` and `hdparm -r1 <dev>`.
  - **macOS**: Unmounts disk partitions via `diskutil unmountDisk <dev>` to prevent OS indexing (Spotlight, `.fseventsd`, `atime` modification), targeting raw character devices (`/dev/rdiskX`).
  - **Hardware Write-Blocker (HWB) Detection**: Identifies physical write-blocking bridge controllers.
- **Bit-Stream Imager**:
  - Real-time sector streaming with concurrent dual hashing (**SHA-256** and **MD5**).
  - Resilient bad-sector handling with zero-filling and acquisition telemetry.

### Subsystem 2: Proprietary CCTV File System Parsers & Vendor SDK
- **Files**: `backend/app/parsers/`, `backend/app/plugins/`
- **Vendor Plugins**:
  - **Dahua / CP Plus (`DHFS`)**: Identifies superblocks, frame headers (`0x44484156`), packed 32-bit timestamp bitmasks, channel identifiers, and `0xFEFEFEFE` deletion markers.
  - **Hikvision (`HIKFS` / `IFS`)**: Scans `HIKF` superblocks, partition tables, `HKVS` video packets, and `0xFFFFFFFF` deleted sectors.
  - **Uniview / Hanwha (`UNVFS` / `WST`)**: Parses `UNVF`, `UNVS`, `WST1` signatures, Unix epoch / bitfield timestamps, and orphaned streams.
  - **Generic Surveillance Carver**: Locates H.264/H.265 NAL unit start codes (`0x00000001` SPS, PPS, IDR, Non-IDR) in unallocated space.
- **Forensic Plugin SDK (`backend/app/plugins/sdk/`)**:
  - **Parallel Carver**: Multi-core sliding-window carver achieving >350 MB/s scanning throughput.
  - **Fragment Reassembly**: Aligns Presentation Time Stamps (PTS), sequence numbers, and cluster offsets for out-of-order sectors.
  - **Bitstream Repair**: Reconstructs Annex-B streams and synthesizes missing SPS/PPS headers.
  - **Audio Demuxer**: Extracts interleaved G.711 / PCM audio tracks.
  - **Quick Triage Engine**: Priority scanning for 24–48 hour incident windows.

### Subsystem 3: Forensic Cryptography, Integrity & Admissibility
- **Files**: `backend/app/services/integrity/`
- **Dual Streaming Hashing**: Memory-safe MD5 + SHA-256 calculation for large multi-terabyte drives.
- **4KB Block-Level Merkle Tree**: Localizes tampering to exact 4 KB physical block offsets.
- **Cryptographic Evidence Manifest**: Immutable JSON manifest recording drive geometry, hashes, and chain of custody.
- **Video Tamper & GOP Splice Analyzer**: Detects timestamp gaps, backward time jumps, missing I-frames, and double compression.
- **TrueTime RTC Clock Drift Corrector**: Calibrates and corrects clock skew when a DVR's CMOS battery is depleted or system clock is desynchronized.
- **Section 63 BSA 2023 / Section 65B IEA Certified PDF Report**: Publication-quality legal report with cryptographic QR code validation.
- **CASE / UCO JSON-LD Exporter**: Interoperable with NIST standard digital evidence systems (EnCase, FTK, Autopsy, Magnet AXIOM).
- **Air-Gapped Standalone CLI**: `python -m app.cli.verify_evidence` for air-gapped forensic lab workstations and judicial verification.

### Subsystem 4: AI Anomaly Review & Grounded Local LLM Pipeline
- **Files**: `backend/app/services/anomaly_reporting/`
- **Explainable Rule-Based Anomaly Detector**: Evaluates structured case records against 11+ forensic failure categories:
  - Baseline SHA-256 hash mismatch
  - Missing/tampered manifest
  - Unknown DVR vendor or low parser confidence (<70%)
  - Non-sequential or broken chain of custody
  - Timestamp gaps (>30s) or overlapping video segments
  - Unallocated sector recovery failures
- **Grounded Ollama LLM Report Generator**:
  - Passes deterministic findings into grounded prompts for local LLMs (e.g. `llama3.2`).
  - Strict anti-hallucination boundaries—the LLM explains only verified structured data.
  - Automatic fallback to deterministic reports if Ollama is offline.
- **Forensic RAG Knowledge Base (`rag_knowledge_base.jsonl`)**: Reference knowledge base of forensic standards, signature formats, and legal guidelines.

### Subsystem 5: Security, RBAC & Database Encryption
- **Files**: `backend/app/core/`
- **Role-Based Access Control (RBAC)**: Roles (`ADMIN`, `EXAMINER`, `REVIEWER`, `PARSER_WORKER`, `AUDITOR`) with fine-grained permissions.
- **Column-Level Encryption at Rest**: `EncryptedText` SQLAlchemy type using Fernet AES-128-CBC + HMAC-SHA256 authenticated encryption.
- **Tamper-Evident Merkle Hash-Chained Audit Trail**: Sequence-numbered, hash-chained audit records with actor identity binding and HMAC verification.

### Subsystem 6: Frontend Desktop Web Client
- **Files**: `frontend/`
- **Architecture**: Modular Vanilla JavaScript (ES6+), CSS3 design system, and HTML5.
- **Key Views**:
  - **Case Management Vault**: Statutory legal metadata, FIR numbers, police station, investigating officer details.
  - **Physical Disk Imager**: Hardware/software write-block status, live telemetry, and sector scanning.
  - **Multi-Camera Synchronized Timeline**: Cross-channel video scrubbing with active vs. carved deleted clip indicators.
  - **AI Anomaly Review Panel**: Live anomaly severity breakdown, Ollama model selector, and grounded forensic report generator.
  - **Court-Ready PDF & CASE/UCO Exporter**: Instant download of forensic certificates and JSON-LD bundles.

---

## 4. Entity-Relationship & Data Model

```mermaid
erDiagram
    USERS ||--o{ AUDIT_LOGS : "performs action"
    CASES ||--|{ EVIDENCE_ITEMS : "contains"
    CASES ||--o{ AUDIT_LOGS : "logs history"
    EVIDENCE_ITEMS ||--|{ CAMERA_CHANNELS : "indexes"
    EVIDENCE_ITEMS ||--|{ RECORDING_CHUNKS : "extracts"
    EVIDENCE_ITEMS ||--o{ AUDIT_LOGS : "tracks custody"
    CAMERA_CHANNELS ||--|{ RECORDING_CHUNKS : "contains"

    USERS {
        int id PK
        string username
        string hashed_password
        string full_name
        string role
        boolean is_active
        datetime created_at
    }

    CASES {
        int id PK
        string case_number UK
        string title
        string description
        string lead_examiner
        string status
        string fir_number
        string police_station
        string district_state
        string court_name
        string seizure_panchnama_no
        string investigating_officer_name
        string investigating_officer_badge
        datetime created_at
        datetime updated_at
    }

    EVIDENCE_ITEMS {
        int id PK
        int case_id FK
        string evidence_number
        string file_path
        bigint file_size_bytes
        string md5_hash
        string sha256_hash
        boolean integrity_verified
        string detected_vendor
        string filesystem_type
        int confidence_score
        string status
        text notes_encrypted
        string processing_copy_path
        string manifest_path
        boolean is_read_only
        datetime preserved_at
        datetime deregistered_at
        text deregistration_reason_encrypted
        datetime ingested_at
    }

    CAMERA_CHANNELS {
        int id PK
        int evidence_id FK
        int channel_number
        string name
        string codec
        string resolution
        int fps
    }

    RECORDING_CHUNKS {
        int id PK
        int evidence_id FK
        int channel_id FK
        datetime start_time
        datetime end_time
        float duration_seconds
        bigint sector_start
        bigint sector_count
        bigint byte_offset
        bigint size_bytes
        boolean is_deleted
        string carve_method
        string extracted_file_path
        string sha256_hash
        string codec
        string source_parser_name
        string source_evidence_sha256_at_parse_time
        datetime parsed_at
        datetime created_at
    }

    AUDIT_LOGS {
        int id PK
        int case_id FK
        int evidence_id FK
        int sequence_number
        int step_index
        string action
        string actor
        int actor_user_id FK
        string actor_session_hash
        datetime timestamp
        text description_encrypted
        json metadata_json
        string metadata_hmac
        string previous_log_hash
        string record_hash
        string row_hmac
    }
```

---

## 5. Complete API Route Matrix

| Route Prefix | Endpoint | Method | Role / Permission Required | Description |
| :--- | :--- | :---: | :--- | :--- |
| `/api/v1/auth` | `/token` | `POST` | Public | Authenticates examiner & issues JWT bearer token |
| `/api/v1/auth` | `/me` | `GET` | Authenticated | Retrieves current user profile & permissions |
| `/api/v1/cases` | `/` | `GET` / `POST` | `CASE_READ` / `CASE_CREATE` | Lists cases or creates a new case with statutory judicial metadata |
| `/api/v1/cases` | `/{id}` | `GET` / `PATCH` / `DELETE` | `CASE_READ` / `CASE_UPDATE` | Manages case details, transfer of custody, and lifecycle |
| `/api/v1/cases` | `/{id}/export/uco` | `GET` | `CASE_READ` | Exports case ontology in CASE / UCO JSON-LD format |
| `/api/v1/evidence` | `/` | `GET` / `POST` | `EVIDENCE_READ` / `EVIDENCE_INGEST` | Ingests evidence, enforces read-only locks & generates manifests |
| `/api/v1/evidence` | `/{id}/verify` | `POST` | `EVIDENCE_VERIFY` | Executes dual streaming hash verification (SHA-256 + MD5) |
| `/api/v1/evidence` | `/{id}/parse` | `POST` | `EVIDENCE_PARSE` | Probes file headers, identifies vendor filesystem, parses channels & clips |
| `/api/v1/evidence` | `/{id}/manifest` | `GET` | `EVIDENCE_READ` | Retrieves cryptographic evidence manifest JSON |
| `/api/v1/evidence` | `/{id}/carve` | `POST` | `EVIDENCE_PARSE` | Carves deleted video clips from unallocated sectors |
| `/api/v1/evidence` | `/{id}/deregister` | `POST` | `EVIDENCE_DEREGISTER` | Deregisters evidence with encrypted audit justification |
| `/api/v1/acquisition`| `/devices` | `GET` | `EVIDENCE_INGEST` | Discovers attached physical storage devices & write-block state |
| `/api/v1/acquisition`| `/start` | `POST` | `EVIDENCE_INGEST` | Initiates hardware/software write-blocked bitstream acquisition |
| `/api/v1/acquisition`| `/status/{job_id}`| `GET` | `EVIDENCE_INGEST` | Live acquisition telemetry (throughput, bad sectors, hashes) |
| `/api/v1/parsers` | `/` | `GET` | `EVIDENCE_READ` | Lists registered vendor plugins |
| `/api/v1/parsers` | `/detect` | `POST` | `EVIDENCE_READ` | Probes binary stream signatures and calculates confidence score |
| `/api/v1/timeline` | `/{evidence_id}` | `GET` | `EVIDENCE_READ` | Aggregates multi-channel recordings into a synchronized timeline |
| `/api/v1/integrity` | `/{id}/tamper-check`| `POST` | `EVIDENCE_VERIFY` | Executes GOP continuity, timestamp gap & tamper analysis |
| `/api/v1/integrity` | `/{id}/merkle-tree` | `GET` | `EVIDENCE_VERIFY` | Computes 4KB block-level Merkle tree roots |
| `/api/v1/integrity` | `/{id}/report/pdf` | `GET` | `CASE_READ` | Generates BSA 2023 / Section 65B certified PDF report with QR code |
| `/api/v1/carver` | `/parallel-carve` | `POST` | `EVIDENCE_PARSE` | Multi-core parallel disk carving pipeline with sliding overlap |
| `/api/v1/anomaly` | `/demo-report` | `POST` | `CASE_READ` | Runs rule anomaly detection with optional grounded Ollama report |
| `/api/v1/anomaly` | `/samples` | `GET` | `CASE_READ` | Returns synthetic forensic records for testing |

---

## 6. End-to-End Forensic Investigation Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor Examiner as Forensic Examiner
    participant UI as Frontend Web Client
    participant API as FastAPI Gateway
    participant WB as Write-Block & Acquisition
    participant Parser as Vendor Parser Engine
    participant Carver as Parallel Carving SDK
    participant Integ as Integrity & Tamper Engine
    participant AI as AI Anomaly Service (Ollama)
    participant Export as Court Report Generator

    Examiner->>UI: Connect Physical Evidence Drive / Load Disk Image
    UI->>API: Initiate Write-Blocked Acquisition / Ingest
    API->>WB: Enforce Kernel Write-Block (blockdev / diskutil)
    WB->>API: Stream Raw Sectors & Compute Dual Hashes (SHA-256 + MD5)
    API->>UI: Evidence Ingested & Read-Only Manifest Created

    Examiner->>UI: Launch Automated Identification & Parsing
    UI->>API: POST /api/v1/evidence/{id}/parse
    API->>Parser: Probe Signatures (DHFS, HIKFS, UNVFS, H.264 NAL)
    Parser->>API: Return Active Channels & Extracted Video Chunks
    API->>Carver: Scan Unallocated Space for Overwritten / Deleted Chunks
    Carver->>API: Return Carved / Reassembled Deleted Footage

    Examiner->>UI: Review Multi-Camera Synchronized Timeline
    UI->>API: Fetch Multi-Channel Timeline & Scrub Footage

    Examiner->>UI: Execute Forensic Integrity & Anomaly Check
    UI->>API: POST /api/v1/integrity/{id}/tamper-check & /anomaly/demo-report
    API->>Integ: Analyze Timestamp Gaps, GOP Splices & Merkle Tree
    API->>AI: Detect Rule Anomalies & Generate Grounded LLM Report
    AI-->>UI: Display Detailed Findings & Risk Score (Clean / Suspicious / Tampered)

    Examiner->>UI: Export Court-Ready Package
    UI->>API: Request BSA 2023 Certificate & CASE/UCO Bundle
    API->>Export: Compile Cryptographic PDF with QR Stamp & JSON-LD Ontology
    Export-->>Examiner: Court-Admissible Forensic Package Ready for Judicial Submission
```

---

## 7. Presentation Slide Deck Outline

Use this 12-slide structure for presentations, defense briefings, or academic project evaluations:

1. **Slide 1: Title & Overview**
   - Title: Multi-Vendor DVR/NVR Forensic Analysis Platform
   - Subtitle: Evidence Acquisition, Deep Filesystem Parsing, AI Anomaly Review & Section 63 BSA 2023 Reporting
2. **Slide 2: The Forensic Challenge in CCTV Investigations**
   - Proprietary, non-mountable filesystems (`DHFS`, `HIKFS`, `UNVFS`).
   - Anti-forensics: intentional footage deletion, power pulls, clock manipulation.
   - Legal requirements for cryptographic proof and strict chain of custody.
3. **Slide 3: High-Level 6-Tier Architecture**
   - Presentation, API & Security, Orchestration, Parsing Engine, Cryptographic Integrity, and AI Review.
4. **Slide 4: Physical Acquisition & Kernel Write-Blocking**
   - OS-level read-only enforcement (`blockdev --setro`, `diskutil unmountDisk`).
   - Streaming dual-hashing (MD5 + SHA-256) and bad-sector zero-fill recovery.
5. **Slide 5: Modular Vendor Parsers**
   - Dahua / CP Plus (`DHFS`, `0x44484156`, `0xFE` deletion markers).
   - Hikvision (`HIKFS`, `HKVS`, `0xFF` deletion markers).
   - Uniview / Hanwha (`UNVFS`, `WST1`) and Generic H.264/H.265 NAL carver.
6. **Slide 6: Advanced Carving & Stream SDK**
   - Multi-core parallel carver (>350 MB/s).
   - Fragmented sector reassembly, Annex-B bitstream repair, audio demuxing, on-scene quick triage.
7. **Slide 7: Multi-Camera Synchronized Timeline**
   - Cross-channel multi-grid synchronization with active vs. carved deleted footage indicators.
8. **Slide 8: Cryptographic Integrity & Tamper Detection**
   - 4KB Merkle tree root hashing for sector-level tamper localization.
   - Video tamper detection (GOP splicing, missing I-frames, time reversals).
   - TrueTime RTC clock drift corrector for desynchronized DVR clocks.
9. **Slide 9: AI-Assisted Anomaly Detection & Local Ollama LLM**
   - Explainable rule-based detection + grounded local LLM (`llama3.2`) explanation.
   - Offline / air-gapped execution with automatic deterministic fallback.
10. **Slide 10: Security, RBAC & Database Protection**
    - Granular RBAC, column-level AES-128-CBC + HMAC-SHA256 encryption at rest.
    - Merkle hash-chained, tamper-evident audit ledger.
11. **Slide 11: Judicial Admissibility & Standard Exports**
    - Section 63 BSA 2023 / Section 65B IEA certified PDF reports with verification QR code.
    - NIST CASE / UCO JSON-LD ontology export and air-gapped standalone CLI verifier.
12. **Slide 12: Summary, Live Demonstration & Future Roadmap**
    - Summary of capabilities, performance metrics, and Phase 2 roadmap.

---

## 8. Directory Structure & Source Code Layout

```
dvr-nvr-forensics/
├── backend/
│   ├── app/
│   │   ├── api/                      # REST API routes (v1)
│   │   │   ├── v1/
│   │   │   │   ├── acquisition.py    # Physical disk discovery & bitstream imaging
│   │   │   │   ├── anomaly.py        # AI Anomaly reporting & Ollama bridge
│   │   │   │   ├── auth.py           # JWT Authentication
│   │   │   │   ├── carver.py         # Parallel carver & triage endpoints
│   │   │   │   ├── cases.py          # Case lifecycle & CASE/UCO export
│   │   │   │   ├── evidence.py       # Evidence ingestion, parsing & verification
│   │   │   │   ├── integrity.py      # Tamper checks, Merkle tree & PDF report
│   │   │   │   ├── parsers.py        # Parser discovery & signature probing
│   │   │   │   ├── router.py         # Central API v1 router
│   │   │   │   └── timeline.py       # Multi-camera timeline aggregation
│   │   │   └── deps.py               # Dependency injection & RBAC guards
│   │   ├── cli/
│   │   │   └── verify_evidence.py    # Air-gapped standalone verification CLI
│   │   ├── core/
│   │   │   ├── config.py             # App settings & environment config
│   │   │   ├── database.py           # Database engine & session maker
│   │   │   ├── encryption.py         # AES-128-CBC / Fernet column encryption
│   │   │   ├── logging.py            # Audit logging setup
│   │   │   ├── rbac.py               # Role & permission definitions
│   │   │   └── security.py           # Password hashing & JWT token management
│   │   ├── models/                   # SQLAlchemy ORM models
│   │   │   ├── audit_log.py          # Tamper-evident hash-chained audit ledger
│   │   │   ├── case.py               # Case with statutory judicial metadata
│   │   │   ├── channel.py            # Camera channel metadata
│   │   │   ├── evidence.py           # Evidence item with lifecycle states
│   │   │   ├── recording.py          # Recording chunk with carving provenance
│   │   │   └── user.py               # User account with RBAC roles
│   │   ├── parsers/                  # Core vendor parsers & base classes
│   │   │   ├── base.py               # BaseDVRParser abstract interface
│   │   │   ├── dahua_dhfs.py         # Dahua / CP Plus DHFS parser
│   │   │   ├── generic_carver.py     # Generic H.264 / H.265 NAL unit carver
│   │   │   ├── hikvision_hikfs.py    # Hikvision HIKFS / IFS parser
│   │   │   └── registry.py           # Dynamic @register_parser registry
│   │   ├── plugins/                  # Extended vendor plugins & SDK
│   │   │   ├── cpplus/               # CP Plus vendor package
│   │   │   ├── dahua/                # Dahua vendor package
│   │   │   ├── hikvision/            # Hikvision vendor package
│   │   │   ├── uniview/              # Uniview / Hanwha Wisenet package
│   │   │   └── sdk/                  # Forensic Carving & Stream SDK
│   │   │       ├── audio_demuxer.py  # G.711 / PCM audio track extraction
│   │   │       ├── bitstream_repair.py# Annex-B rebuild & SPS/PPS repair
│   │   │       ├── parallel_carver.py# Multi-core sliding-window carver
│   │   │       ├── reassembly.py     # Fragmented sector PTS reassembly
│   │   │       └── triage.py         # On-scene 24-48h quick triage engine
│   │   ├── schemas/                  # Pydantic validation models
│   │   ├── services/                 # Business logic services
│   │   │   ├── anomaly_reporting/    # Rule detector, Ollama LLM prompt & RAG
│   │   │   ├── integrity/            # Hashes, Merkle, Tamper, TrueTime, Court PDF
│   │   │   ├── case_service.py       # Case management & chain of custody
│   │   │   ├── disk_acquisition.py   # Physical disk discovery & live imaging
│   │   │   ├── evidence_service.py   # Ingestion, parsing & verification
│   │   │   ├── export_service.py     # CASE/UCO JSON-LD export service
│   │   │   ├── hash_service.py       # Streaming hashing utility
│   │   │   └── write_blocker.py      # Kernel & filesystem write-block controller
│   │   └── main.py                   # FastAPI Application Entrypoint
│   ├── tests/                        # 111 Automated unit & integration tests
│   ├── requirements.txt              # Dependencies
│   └── pytest.ini                    # Pytest configuration
├── frontend/                         # Desktop-first web client
│   ├── css/                          # CSS design system & view styling
│   ├── js/                           # Modular ES6 JavaScript client
│   │   ├── api.js                    # API client wrapper
│   │   ├── app.js                    # Core UI controller & state management
│   │   ├── evidence.js               # Evidence vault, parsing & carver UI
│   │   ├── mockData.js               # Offline demonstration data
│   │   ├── timeline.js               # Multi-camera synchronized timeline
│   │   └── ui.js                     # Toast & UI helper utilities
│   └── index.html                    # Single-page application entrypoint
├── sample_evidence/                  # Synthetic forensic test image generators
│   └── generate_samples.py
├── docs/                             # Additional technical documentation & roadmaps
└── README.md
```

---

## 9. Quickstart & Testing Guide

### 1. Setup Environment
```bash
cd backend
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Generate Synthetic Forensic Test Disk Images
```bash
python sample_evidence/generate_samples.py
```
This generates synthetic forensic disk images with genuine vendor structures:
- `sample_evidence/sample_dahua_dhfs.raw` (Dahua / CP Plus `DHFS`)
- `sample_evidence/sample_hikvision_hikfs.raw` (Hikvision `HIKFS`)
- `sample_evidence/sample_raw_carve.raw` (Generic H.264 / H.265 streams)

### 3. Run Automated Tests
```bash
PYTHONPATH=backend pytest backend/tests -v
```
*(All 111 automated tests covering acquisition, parsers, carving, integrity, and anomaly detection)*

### 4. Start the Application

#### Windows
```bat
start_windows.bat
```

#### macOS/Linux
```bash
PYTHONPATH=backend uvicorn app.main:app --app-dir backend --reload --port 8000
```

- **Web Interface**: [http://localhost:8000/app](http://localhost:8000/app)
- **Interactive API Documentation**: disabled by default; set `ENABLE_DOCS=True` in `.env` to expose `/docs`

### 5. Air-Gapped Standalone Verification CLI
```bash
# Verify evidence disk image against manifest:
python -m app.cli.verify_evidence sample_evidence/sample_dahua_dhfs.raw data/exports/EVD-001.manifest.json

# Verify evidence disk image against SHA-256 baseline hash with Merkle tree calculation:
python -m app.cli.verify_evidence sample_evidence/sample_hikvision_hikfs.raw --sha256 <EXPECTED_SHA256> --check-merkle
```
