# Technical Stack & Architectural Specification
## Multi-Vendor DVR/NVR Forensic Analysis Platform

---

## 1. Executive Overview
The **Multi-Vendor DVR/NVR Forensic Analysis Platform** is an enterprise-grade digital forensics workstation engineered for the acquisition, demuxing, stream carving, frame-accurate synchronization, and court-admissible reporting of surveillance video evidence from proprietary and corrupted embedded DVR/NVR filesystems.

```
┌───────────────────────────────────────────────────────────────────────────────────┐
│                                 FRONTEND LAYER                                    │
│  HTML5 + Vanilla CSS3 (Custom Design System) + ES6+ Modular Vanilla JavaScript   │
│  ├── Multi-Camera Synchronized Timeline (Canvas 2D + Web Audio + Scrubber Engine)│
│  ├── Forensic CCTV Stream Player (Frame-accurate stepping + NAL Dissector)       │
│  ├── Multi-Core ProcessPool Carver UI (4MB - 1024MB Buffers, 1 - 32 Cores)        │
│  └── Live Hardware Device Discovery & Direct Acquisition Manager                 │
└────────────────────────────────────────┬──────────────────────────────────────────┘
                                         │ RESTful APIs (HTTP Range, JSON, Stream)
┌────────────────────────────────────────▼──────────────────────────────────────────┐
│                                  BACKEND CORE                                     │
│  FastAPI (Python 3.14+) + Uvicorn (uvloop ASGI) + Pydantic v2 Settings/Validation│
│  ├── Authentication & Security (JWT, OAuth2, Passlib PBKDF2-SHA256, RBAC Guard)   │
│  ├── Cryptographic Integrity Engine (Block-by-Block SHA-256 / MD5 Hashing)       │
│  ├── Immutable Audit Logging (Hash-Chained Chain-of-Custody Ledger)               │
│  └── Judicial Report Generation (ReportLab Platypus Multi-Page PDF Engine)        │
└────────────────────────────────────────┬──────────────────────────────────────────┘
                                         │
┌────────────────────────────────────────▼──────────────────────────────────────────┐
│                     STREAM DEMUXER & MULTI-CORE CARVER ENGINE                     │
│  ├── ProcessPoolExecutor (Bypasses Python GIL for True Parallel Execution >350MB/s)│
│  ├── DahuaDHFSParser (DHFS v4.1 Superblock, DHAV 0xFD/0xFC/0xFE Deleted Frames)   │
│  ├── HikvisionHIKFSParser (HIKFS Superblock, HKVS 0x00 Active / 0xFF Carved)      │
│  ├── UniviewUNVFSParser (UNVFS Superblock, UNVS 0x01 Keyframe / 0x00 Subframe)    │
│  ├── GenericH264H265Carver (Annex-B 0x00000001 NAL Scanning, SPS/PPS/IDR/HEVC)     │
│  └── Dynamic Plugin SDK & Vendor Registry (Automatic probe & signature scoring)   │
└────────────────────────────────────────┬──────────────────────────────────────────┘
                                         │
┌────────────────────────────────────────▼──────────────────────────────────────────┐
│                          PERSISTENCE & STORAGE LAYER                              │
│  ├── SQLAlchemy 2.0 ORM (Declarative Models, Relationships & Transaction Control) │
│  ├── SQLite (WAL Mode, Read-Only Forensic Write-Block Verification)               │
│  └── Alembic (Database Schema Migrations & Versioning)                            │
└───────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Comprehensive Technology Breakdown

### 2.1 Backend Core & API Architecture
| Technology | Version / Spec | Purpose & Architectural Role |
| :--- | :--- | :--- |
| **Python** | `3.14+` | Core programming language powering low-level binary parsing, memory-mapped disk IO, and concurrent carving pipelines. |
| **FastAPI** | `0.141+` | High-performance asynchronous web framework providing type-safe routing, dependency injection, and automatic OpenAPI documentation. |
| **Uvicorn & uvloop** | `0.52+` | Lightning-fast ASGI server implementation utilizing `uvloop` for asynchronous request dispatching. |
| **Pydantic v2** | `2.13+` | Strict data validation, schema enforcement, and type serialization with Rust-powered validation speed. |
| **Starlette & AnyIO** | `1.6+` / `4.14+` | Underlying asynchronous toolkit providing HTTP streaming, Range headers (`HTTP 206`), and background tasks. |

---

### 2.2 Database & Storage Layer
| Technology | Purpose & Implementation Details |
| :--- | :--- |
| **SQLAlchemy 2.0** | Enterprise ORM implementing clean declarative mapping across Cases, Evidence Items, Camera Channels, Recording Chunks, and Audit Logs. |
| **SQLite (WAL Mode)** | Local, zero-configuration database operating in Write-Ahead Logging mode for concurrent reads and writes with ACID transaction guarantees. |
| **Alembic** | Version-controlled database migration framework managing schema lifecycle and schema synchronizations. |

---

### 2.3 Forensic Stream Parsing & Multi-Core Carver Engine
| Engine Component | Technical Specification & Implementation |
| :--- | :--- |
| **ProcessPoolExecutor** | True multi-core CPU concurrency bypassing Python's GIL. Distributes physical disk sectors across 1 to 32 worker processes, achieving carving throughput >350 MB/s. |
| **Memory Buffer Architecture** | Configurable chunk sizes (4 MB, 8 MB, 16 MB, 32 MB, 64 MB, 128 MB, 256 MB, 512 MB, 1024 MB) with 64 KB sector boundary overlap to eliminate boundary clipping. |
| **Dahua / CP Plus Engine** | Full decoder for DHFS v4.1 superblocks, channel descriptors, DHAV frame headers (`0xFD` I-Frame, `0xFC` P-Frame, `0xFE` Carved Deleted Frame), and 32-bit packed timestamps. |
| **Hikvision Engine** | Parser for HIKFS filesystems, master directory structures, HKVS stream packets (`0x00` Intact, `0xFF` Carved Deleted), and multi-timescale Unix/UTC clocks. |
| **Uniview / Hanwha Engine** | Parser for UNVFS structures and UNVS frame types (`0x01` Keyframe, `0x00` Subframe). |
| **Generic Raw Stream Carver** | Deep sector scanner identifying H.264/AVC and H.265/HEVC Annex-B start codes (`0x00000001` / `0x000001`), classifying NAL units (SPS, PPS, IDR, VCL, SEI). |
| **Plugin SDK & Registry** | Extensible object-oriented plugin architecture with automatic probe scoring (`DetectionResult`) and dynamic parser loading. |

---

### 2.4 Cryptographic Security & Integrity Verification
| Security Layer | Implementation Details |
| :--- | :--- |
| **Cryptographic Hashing** | Dual **SHA-256** and **MD5** calculation on every evidence item, physical sector range, and carved bitstream chunk (`hashlib`). |
| **Authentication & Tokens** | **OAuth2 with JWT (JSON Web Tokens)** via `python-jose` for secure stateless examiner sessions. |
| **Password Hashing** | Salted **PBKDF2-SHA256** hashing via `passlib` for court-standard credential security. |
| **Role-Based Access Control** | Granular permission hierarchy (`EVIDENCE_READ`, `EVIDENCE_INGEST`, `EVIDENCE_CARVE`, `AUDIT_EXPORT`, etc.). |
| **Immutable Audit Trail** | Cryptographically chained audit event logger recording timestamp, examiner ID, action, byte offsets, and SHA-256 checksums. |

---

### 2.5 Frontend & User Experience Stack
| Layer | Technology & Features |
| :--- | :--- |
| **Structure & Markups** | Clean semantic **HTML5** with dedicated views for Dashboard, Evidence Management, Timeline Analysis, Recovery Carver, and Audit Lineage. |
| **Styling & Theme** | Modern **Vanilla CSS3** featuring a tailored dark forensic palette, CSS Grid layouts, glassmorphic panels, and custom HUD overlays. |
| **Typography** | Premium Google Fonts (`Outfit` for UI headings, `Inter` for data tables, `JetBrains Mono` for hex offsets, LBA sectors, and timecodes). |
| **Client Logic** | Modular **ES6+ JavaScript** (`app.js`, `evidence.js`, `timeline.js`, `api.js`, `ui.js`) without heavy external runtime dependencies. |
| **Vector Visuals** | Inline scalable SVG iconography with zero render lag and crisp display scaling. |

---

### 2.6 Forensic Video Decoding & Playback Engine
| Capability | Implementation & Capabilities |
| :--- | :--- |
| **Forensic CCTV Monitor Canvas** | **HTML5 Canvas 2D Engine** rendering surveillance playback, optical center crosshairs, calibration gridlines, scanlines, and real-time CCTV HUD. |
| **Frame-Accurate Stepping** | Frame stepper supporting `-1 Frame` / `+1 Frame` (1/25s precision) and `-5s` / `+5s` transport jumps for forensic verification. |
| **HTTP Range Streaming** | Backend `HTTP 206 Partial Content` streaming allowing seekable bitstream streaming in standard web browsers. |
| **Dissected GOP Inspector** | Visual frame inspection table displaying NAL categories (SPS, PPS, IDR, P-Slice, Carved) with one-click direct player seek. |
| **Hex & ASCII Inspector** | Byte-level offset inspector displaying raw hexadecimal dumps and ASCII interpretations. |
| **Judicial Snapshot Capture** | One-click export of the currently inspected frame into high-resolution PNG with cryptographic hash, LBA sector, and UTC time watermark. |

---

### 2.7 Judicial Reporting & Forensic Export
| Feature | Technology & Output |
| :--- | :--- |
| **Court-Admissible PDF Export** | **ReportLab Platypus Engine** generating formatted forensic reports with case metadata, integrity hashes, and chain-of-custody signature blocks. |
| **Raw Bitstream Export** | Streaming extraction of carved video chunks to standalone `.raw` / `.h264` files compatible with VLC, FFplay, and Amped FIVE. |
| **Lineage & Traceability Graph** | Complete JSON serialization of the digital evidence chain-of-custody. |

---

### 2.8 Quality Assurance & Testing Suite
| Tool | Configuration / Metric |
| :--- | :--- |
| **pytest** | `9.1+` automated test harness across all backend modules. |
| **pytest-asyncio** | Strict mode asynchronous test execution. |
| **Test Coverage** | **115 Passing Tests** covering parsers, multi-core carvers, disk acquisitions, timeline synchronizations, and streaming endpoints. |

---

## 3. Directory & Module Architecture

```
dvr-nvr-forensics/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   └── v1/             # REST API routes (auth, cases, evidence, timeline, parsers, anomalies)
│   │   ├── core/               # Configuration, security, database initialization, logging, RBAC
│   │   ├── models/             # SQLAlchemy declarative database entities
│   │   ├── parsers/            # Vendor demuxers (Dahua, Hikvision, Uniview, Generic Carver, Registry)
│   │   ├── schemas/            # Pydantic request and response contracts
│   │   └── services/           # Business logic, hashing, disk acquisition, PDF reporting
│   ├── scripts/                # Database reset and clean-slate initialization utilities
│   └── tests/                  # 115 comprehensive unit & integration tests
├── frontend/
│   ├── css/                    # Custom styling, dark forensic theme, timeline and player layouts
│   ├── js/                     # ES6 modular JavaScript (app, evidence, timeline, api, ui)
│   └── index.html              # Single Page Application entry point
├── sample_evidence/            # Synthetic forensic raw disk images generator (.raw / .dd)
├── exports/                    # Generated judicial PDF reports and extracted bitstream clips
└── data/                       # Local SQLite database and active forensic workspace cache
```
