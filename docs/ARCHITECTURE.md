# DVR/NVR Forensic Analysis Platform — Technical Architecture Specification

This document provides the full technical architecture and engineering reference for the **Multi-Vendor DVR/NVR Forensic Analysis Platform**.

---

## 1. System Overview & Statutory Standards

The platform is designed to provide forensic acquisition, parsing, video carving, integrity verification, and court reporting for surveillance DVR/NVR systems.

### Key Statutory Standards:
- **Section 63 of Bharatiya Sakshya Adhiniyam (BSA), 2023** (formerly Section 65B Indian Evidence Act): Cryptographic evidence verification certificates with tamper-proof HMAC seals and QR codes.
- **NIST CASE / UCO (Cyber-investigation Analysis Standard Expression / Unified Cyber Ontology)**: Interoperability format for digital evidence ontologies (JSON-LD).
- **ISO/IEC 27037**: Guidelines for identification, collection, acquisition, and preservation of digital evidence.

---

## 2. Six-Tier Architecture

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

## 3. Subsystem Breakdown

### 3.1 Kernel Write-Blocker & Bitstream Imager
- **OS Layer Control**: Invokes `blockdev --setro` on Linux, and `diskutil unmountDisk` on macOS before opening character devices `/dev/rdiskX`.
- **Live Dual Hash**: Memory-safe single-pass SHA-256 and MD5 hashing without writing temporary unhashed data.
- **Bad-Sector Recovery**: Replaces unreadable sectors with zero-filled blocks and logs defect sector offsets.

### 3.2 Vendor Parser Plugins & Forensic SDK
- **Base Architecture**: `BaseDVRParser` with `@register_parser` dynamic discovery.
- **Dahua / CP Plus (`DHFS`)**: Detects `DHFS` superblocks, parses `DHAV` frame headers (`0x44484156`), decodes packed 32-bit timestamps, and scans for `0xFEFEFEFE` deletion patterns.
- **Hikvision (`HIKFS` / `IFS`)**: Scans `HIKF` partition layouts, parses `HKVS` video frames (`0x484B5653`), and recovers `0xFFFFFFFF` deleted frames.
- **Uniview / Hanwha (`UNVFS` / `WST`)**: Identifies `UNVF`, `UNVS`, `WST1` signatures and extracts continuous video segments.
- **Generic Carver**: Reconstructs H.264/H.265 NAL units (`0x00000001` SPS, PPS, IDR frames).
- **Parallel Carver**: Multi-core worker pool scanning multi-gigabyte disk images across overlapping sliding windows (>350 MB/s).
- **Fragmented Reassembly**: Correlates Presentation Time Stamps (PTS) and GOP sequences to reassemble out-of-order sectors.
- **Bitstream Repair**: Rebuilds Annex-B byte streams, synthesizing missing SPS/PPS parameter sets.
- **Audio Demuxer**: Demultiplexes interleaved G.711 / PCM audio.
- **On-Scene Quick Triage**: Targeted scanning prioritizing the critical 24–48 hour incident timeframe.

### 3.3 Integrity & Tamper Detection Subsystem
- **4KB Merkle Tree**: Localizes tampering or disk corruption to exact physical 4 KB blocks.
- **Video Tamper Analysis**: Identifies frame drop intervals, backward time jumps, missing I-frames (GOP splice), and double-compression artifacts.
- **TrueTime RTC Calibration**: Corrects desynchronized or manipulated DVR internal clocks using validated external anchor events.
- **Section 63 BSA 2023 / Section 65B IEA Certified PDF Generator**: Publication-grade PDF report with cryptographic QR code validation.
- **CASE/UCO Standard Exporter**: Exports case data in JSON-LD format matching NIST and international digital forensics standards.
- **Air-Gapped Standalone CLI**: `python -m app.cli.verify_evidence` for air-gapped lab verification.

### 3.4 AI Anomaly Detection & Grounded LLM Review
- **Explainable Rule-Based Anomaly Detector**: Evaluates structured case records across 11+ rule checks:
  1. Hash mismatches (baseline vs current SHA-256)
  2. Missing/unverified manifests
  3. Missing physical files or zero-byte disk images
  4. Unknown DVR vendor or low parser confidence (<70%)
  5. Broken or out-of-order chain-of-custody logs
  6. Timeline gaps (>30s) and overlapping video clips
  7. Failed deleted sector recoveries
- **Grounded Ollama Prompting**: Formats deterministic findings into structured prompts for local LLMs (`llama3.2`) with strict anti-hallucination boundaries.
- **RAG Knowledge Base**: Curated reference knowledge in `rag_knowledge_base.jsonl`.

### 3.5 Security, RBAC & Database Encryption
- **RBAC**: Roles (`ADMIN`, `EXAMINER`, `REVIEWER`, `PARSER_WORKER`, `AUDITOR`) with fine-grained permissions.
- **Column-Level Encryption**: `EncryptedText` SQLAlchemy column type using Fernet AES-128-CBC + HMAC-SHA256 authenticated encryption.
- **Tamper-Evident Audit Ledger**: Sequence-numbered, hash-chained audit records with actor identity binding and HMAC verification.

---

## 4. Entity-Relationship Data Model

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

## 5. End-to-End Investigation Flow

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
